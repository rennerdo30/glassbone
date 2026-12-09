//! Clean-room pure-Rust WDDM D3D11 User-Mode Display Driver (`glassbone_umd64.dll`)
//! backing unmodified Windows 11 `d3d11.dll` and `dxgi.dll` via Linux Mesa OpenGL 4.3 / EGL.
//!
//! Exports `OpenAdapter10_2` (and `OpenAdapter10`) -> `D3D10_2DDI_ADAPTERFUNCS` ->
//! `D3D11DDI_DEVICEFUNCS` + `DXGI_DDI_BASE_FUNCTIONS`, compiling SM 4.0/5.0 bytecode to
//! GLSL 4.30 core via `crate::dxbc` and presenting directly to Glassbone's Wayland `HWND`.

use crate::dxbc::{
    CS_CB_BINDING_BASE, CS_TEX_UNIT_BASE, CompiledDxbc, ComponentType, PS_CB_BINDING_BASE,
    PS_TEX_UNIT_BASE, ShaderStage, SignatureElement, VS_CB_BINDING_BASE, VS_TEX_UNIT_BASE,
    compile_dxbc_to_glsl, compile_shex_tokens_to_glsl,
};
use crate::runtime::SudGuard;
use crate::user32::{get_primary_hwnd, present_hwnd_pixels};
use core::ffi::{c_char, c_int, c_void};
use core::ptr;
use std::collections::HashMap;
use std::ffi::CString;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

const S_OK: i32 = 0;
const E_INVALIDARG: i32 = -2_147_024_809; // 0x80070057
const E_NOTIMPL: i32 = -2_147_467_263; // 0x80004001

// D3D10 / D3D11 WDDM DDI supported version identifiers:
// ((InterfaceVersion << 32) | (BuildVersion << 16))
// D3D11_0_7_DDI_SUPPORTED = ((0x000B000A) << 32) | (2 << 16) = 0x000B_000A_0002_0000
const D3D11_0_7_DDI_SUPPORTED: u64 = 0x000B_000A_0002_0000;
const D3D10_1_DDI_SUPPORTED: u64 = 0x000A_0001_0004_0000;
const D3D10_0_DDI_SUPPORTED: u64 = 0x000A_0006_0000_0000;

const SUPPORTED_DDI_VERSIONS: &[u64] = &[
    D3D11_0_7_DDI_SUPPORTED,
    D3D10_1_DDI_SUPPORTED,
    D3D10_0_DDI_SUPPORTED,
];

const UMD11_ADAPTER_MAGIC: usize = 0x4431_3141; // "D11A"

/* ---------------- EGL / OpenGL 4.3 Dynamic Loader ---------------- */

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
const EGL_CONTEXT_MAJOR_VERSION: i32 = 0x3098;
const EGL_CONTEXT_MINOR_VERSION: i32 = 0x30FB;
const EGL_CONTEXT_OPENGL_PROFILE_MASK: i32 = 0x30FD;
const EGL_CONTEXT_OPENGL_CORE_PROFILE_BIT: i32 = 0x0001;
const EGL_NONE: i32 = 0x3038;

const GL_COLOR_BUFFER_BIT: u32 = 0x0000_4000;
const GL_POINTS: u32 = 0x0000;
const GL_LINES: u32 = 0x0001;
const GL_LINE_STRIP: u32 = 0x0003;
const GL_TRIANGLES: u32 = 0x0004;
const GL_TRIANGLE_STRIP: u32 = 0x0005;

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
const GL_FRONT: u32 = 0x0404;
const GL_BACK: u32 = 0x0405;
const GL_FRONT_AND_BACK: u32 = 0x0408;
const GL_LINE_MODE: u32 = 0x1B01;
const GL_FILL_MODE: u32 = 0x1B02;

const GL_CULL_FACE: u32 = 0x0B44;
const GL_DEPTH_TEST: u32 = 0x0B71;
const GL_STENCIL_TEST: u32 = 0x0B90;
const GL_BLEND: u32 = 0x0BE2;
const GL_SCISSOR_TEST: u32 = 0x0C11;
const GL_UNPACK_ALIGNMENT: u32 = 0x0CF5;
const GL_PACK_ALIGNMENT: u32 = 0x0D05;
const GL_UNPACK_ROW_LENGTH: u32 = 0x0CF2;

const GL_BYTE: u32 = 0x1400;
const GL_UNSIGNED_BYTE: u32 = 0x1401;
const GL_SHORT: u32 = 0x1402;
const GL_UNSIGNED_SHORT: u32 = 0x1403;
const GL_INT: u32 = 0x1404;
const GL_UNSIGNED_INT: u32 = 0x1405;
const GL_FLOAT: u32 = 0x1406;
const GL_HALF_FLOAT: u32 = 0x140B;

const GL_COLOR: u32 = 0x1800;
const GL_DEPTH: u32 = 0x1801;
const GL_STENCIL: u32 = 0x1802;
const GL_DEPTH_STENCIL: u32 = 0x84F9;

const GL_RED: u32 = 0x1903;
const GL_RG: u32 = 0x8227;
const GL_RGBA: u32 = 0x1908;
const GL_BGRA: u32 = 0x80E1;
const GL_DEPTH_COMPONENT: u32 = 0x1902;

const GL_R8: u32 = 0x8229;
const GL_RG8: u32 = 0x822B;
const GL_RGBA8: u32 = 0x8058;
const GL_SRGB8_ALPHA8: u32 = 0x8C43;
const GL_R16F: u32 = 0x822D;
const GL_RG16F: u32 = 0x822F;
const GL_RGBA16F: u32 = 0x881A;
const GL_R32F: u32 = 0x822E;
const GL_RG32F: u32 = 0x8230;
const GL_RGBA32F: u32 = 0x8814;
const GL_R32UI: u32 = 0x8236;
const GL_RGBA32UI: u32 = 0x8D70;
const GL_DEPTH_COMPONENT32F: u32 = 0x8CAC;
const GL_DEPTH24_STENCIL8: u32 = 0x88F0;
const GL_UNSIGNED_INT_24_8: u32 = 0x84FA;

const GL_TEXTURE_1D: u32 = 0x0DE0;
const GL_TEXTURE_2D: u32 = 0x0DE1;
const GL_TEXTURE_3D: u32 = 0x806F;
const GL_TEXTURE_CUBE_MAP: u32 = 0x8513;
const GL_TEXTURE0: u32 = 0x84C0;
const GL_TEXTURE_MAG_FILTER: u32 = 0x2800;
const GL_TEXTURE_MIN_FILTER: u32 = 0x2801;
const GL_TEXTURE_WRAP_S: u32 = 0x2802;
const GL_TEXTURE_WRAP_T: u32 = 0x2803;
const GL_TEXTURE_WRAP_R: u32 = 0x8072;
const GL_TEXTURE_BORDER_COLOR: u32 = 0x1004;
const GL_NEAREST: i32 = 0x2600;
const GL_LINEAR: i32 = 0x2601;
const GL_LINEAR_MIPMAP_LINEAR: i32 = 0x2703;
const GL_REPEAT: i32 = 0x2901;
const GL_MIRRORED_REPEAT: i32 = 0x8370;
const GL_CLAMP_TO_EDGE: i32 = 0x812F;
const GL_CLAMP_TO_BORDER: i32 = 0x812D;

const GL_ARRAY_BUFFER: u32 = 0x8892;
const GL_ELEMENT_ARRAY_BUFFER: u32 = 0x8893;
const GL_UNIFORM_BUFFER: u32 = 0x8A11;
const GL_SHADER_STORAGE_BUFFER: u32 = 0x90D2;
const GL_COPY_READ_BUFFER: u32 = 0x8F36;
const GL_COPY_WRITE_BUFFER: u32 = 0x8F37;
const GL_DYNAMIC_DRAW: u32 = 0x88E8;

const GL_FRAGMENT_SHADER: u32 = 0x8B30;
const GL_VERTEX_SHADER: u32 = 0x8B31;
const GL_COMPUTE_SHADER: u32 = 0x91B9;
const GL_COMPILE_STATUS: u32 = 0x8B81;
const GL_LINK_STATUS: u32 = 0x8B82;

const GL_FRAMEBUFFER: u32 = 0x8D40;
const GL_READ_FRAMEBUFFER: u32 = 0x8CA8;
const GL_DRAW_FRAMEBUFFER: u32 = 0x8CA9;
const GL_COLOR_ATTACHMENT0: u32 = 0x8CE0;
const GL_DEPTH_ATTACHMENT: u32 = 0x8D00;
const GL_DEPTH_STENCIL_ATTACHMENT: u32 = 0x821A;
const GL_READ_WRITE: u32 = 0x88BA;
const GL_ALL_BARRIER_BITS: u32 = 0xFFFF_FFFF;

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
type FnGlClearBufferfv = unsafe extern "C" fn(u32, i32, *const f32);
type FnGlClearBufferfi = unsafe extern "C" fn(u32, i32, f32, i32);
type FnGlClearBufferiv = unsafe extern "C" fn(u32, i32, *const i32);
type FnGlReadPixels = unsafe extern "C" fn(i32, i32, i32, i32, u32, u32, *mut c_void);
type FnGlFlush = unsafe extern "C" fn();
type FnGlPixelStorei = unsafe extern "C" fn(u32, i32);
type FnGlGenTextures = unsafe extern "C" fn(i32, *mut u32);
type FnGlDeleteTextures = unsafe extern "C" fn(i32, *const u32);
type FnGlActiveTexture = unsafe extern "C" fn(u32);
type FnGlBindTexture = unsafe extern "C" fn(u32, u32);
type FnGlTexParameteri = unsafe extern "C" fn(u32, u32, i32);
type FnGlTexImage2D = unsafe extern "C" fn(u32, i32, i32, i32, i32, i32, u32, u32, *const c_void);
type FnGlTexSubImage2D =
    unsafe extern "C" fn(u32, i32, i32, i32, i32, i32, u32, u32, *const c_void);
type FnGlGenerateMipmap = unsafe extern "C" fn(u32);
type FnGlGenSamplers = unsafe extern "C" fn(i32, *mut u32);
type FnGlDeleteSamplers = unsafe extern "C" fn(i32, *const u32);
type FnGlBindSampler = unsafe extern "C" fn(u32, u32);
type FnGlSamplerParameteri = unsafe extern "C" fn(u32, u32, i32);
type FnGlSamplerParameterfv = unsafe extern "C" fn(u32, u32, *const f32);
type FnGlBindImageTexture = unsafe extern "C" fn(u32, u32, i32, u8, i32, u32, u32);
type FnGlGenFramebuffers = unsafe extern "C" fn(i32, *mut u32);
type FnGlBindFramebuffer = unsafe extern "C" fn(u32, u32);
type FnGlFramebufferTexture2D = unsafe extern "C" fn(u32, u32, u32, u32, i32);
type FnGlDrawBuffers = unsafe extern "C" fn(i32, *const u32);
type FnGlBlitFramebuffer = unsafe extern "C" fn(i32, i32, i32, i32, i32, i32, i32, i32, u32, u32);
type FnGlGenBuffers = unsafe extern "C" fn(i32, *mut u32);
type FnGlDeleteBuffers = unsafe extern "C" fn(i32, *const u32);
type FnGlBindBuffer = unsafe extern "C" fn(u32, u32);
type FnGlBindBufferBase = unsafe extern "C" fn(u32, u32, u32);
type FnGlBufferData = unsafe extern "C" fn(u32, isize, *const c_void, u32);
type FnGlCopyBufferSubData = unsafe extern "C" fn(u32, u32, isize, isize, isize);
type FnGlGenVertexArrays = unsafe extern "C" fn(i32, *mut u32);
type FnGlBindVertexArray = unsafe extern "C" fn(u32);
type FnGlEnableVertexAttribArray = unsafe extern "C" fn(u32);
type FnGlDisableVertexAttribArray = unsafe extern "C" fn(u32);
type FnGlVertexAttribPointer = unsafe extern "C" fn(u32, i32, u32, u8, i32, *const c_void);
type FnGlVertexAttribIPointer = unsafe extern "C" fn(u32, i32, u32, i32, *const c_void);
type FnGlVertexAttribDivisor = unsafe extern "C" fn(u32, u32);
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
type FnGlDrawArrays = unsafe extern "C" fn(u32, i32, i32);
type FnGlDrawArraysInstanced = unsafe extern "C" fn(u32, i32, i32, i32);
type FnGlDrawElementsBaseVertex = unsafe extern "C" fn(u32, i32, u32, *const c_void, i32);
type FnGlDrawElementsInstancedBaseVertex =
    unsafe extern "C" fn(u32, i32, u32, *const c_void, i32, i32);
type FnGlDispatchCompute = unsafe extern "C" fn(u32, u32, u32);
type FnGlMemoryBarrier = unsafe extern "C" fn(u32);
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

struct Gl11Backend {
    dpy: *mut c_void,
    ctx: *mut c_void,
    surf: *mut c_void,
    make_current: FnEglMakeCurrent,
    viewport: FnGlViewport,
    scissor: FnGlScissor,
    enable: FnGlEnable,
    disable: FnGlDisable,
    clear_buffer_fv: FnGlClearBufferfv,
    clear_buffer_fi: FnGlClearBufferfi,
    clear_buffer_iv: FnGlClearBufferiv,
    read_pixels: FnGlReadPixels,
    flush: FnGlFlush,
    pixel_store_i: FnGlPixelStorei,
    gen_textures: FnGlGenTextures,
    delete_textures: FnGlDeleteTextures,
    active_texture: FnGlActiveTexture,
    bind_texture: FnGlBindTexture,
    tex_param_i: FnGlTexParameteri,
    tex_image_2d: FnGlTexImage2D,
    tex_sub_image_2d: FnGlTexSubImage2D,
    gen_mipmap: FnGlGenerateMipmap,
    gen_samplers: FnGlGenSamplers,
    delete_samplers: FnGlDeleteSamplers,
    bind_sampler: FnGlBindSampler,
    sampler_param_i: FnGlSamplerParameteri,
    sampler_param_fv: FnGlSamplerParameterfv,
    bind_image_texture: FnGlBindImageTexture,
    gen_fbos: FnGlGenFramebuffers,
    bind_fbo: FnGlBindFramebuffer,
    fbo_tex_2d: FnGlFramebufferTexture2D,
    draw_buffers: FnGlDrawBuffers,
    blit_fbo: FnGlBlitFramebuffer,
    gen_buffers: FnGlGenBuffers,
    delete_buffers: FnGlDeleteBuffers,
    bind_buffer: FnGlBindBuffer,
    bind_buffer_base: FnGlBindBufferBase,
    buffer_data: FnGlBufferData,
    copy_buffer_sub_data: FnGlCopyBufferSubData,
    gen_vaos: FnGlGenVertexArrays,
    bind_vao: FnGlBindVertexArray,
    enable_attrib: FnGlEnableVertexAttribArray,
    disable_attrib: FnGlDisableVertexAttribArray,
    attrib_ptr: FnGlVertexAttribPointer,
    attrib_iptr: FnGlVertexAttribIPointer,
    attrib_divisor: FnGlVertexAttribDivisor,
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
    draw_arrays: FnGlDrawArrays,
    draw_arrays_inst: FnGlDrawArraysInstanced,
    draw_elems_base: FnGlDrawElementsBaseVertex,
    draw_elems_inst_base: FnGlDrawElementsInstancedBaseVertex,
    dispatch_compute: FnGlDispatchCompute,
    memory_barrier: FnGlMemoryBarrier,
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
    work_fbo: u32,
    read_fbo: u32,
    default_tex_2d: u32,
}
unsafe impl Send for Gl11Backend {}

impl Gl11Backend {
    #[allow(clippy::missing_transmute_annotations)]
    fn init() -> Option<Self> {
        let lib_egl = unsafe { dlopen(c"libEGL.so.1".as_ptr(), RTLD_LAZY | RTLD_GLOBAL) };
        let lib_gl = unsafe { dlopen(c"libOpenGL.so.0".as_ptr(), RTLD_LAZY | RTLD_GLOBAL) };
        if lib_egl.is_null() || lib_gl.is_null() {
            eprintln!("[glassbone-d3d11] failed to dlopen libEGL.so.1 / libOpenGL.so.0");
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

            let ctx_attrs_43 = [
                EGL_CONTEXT_MAJOR_VERSION,
                4,
                EGL_CONTEXT_MINOR_VERSION,
                3,
                EGL_CONTEXT_OPENGL_PROFILE_MASK,
                EGL_CONTEXT_OPENGL_CORE_PROFILE_BIT,
                EGL_NONE,
            ];
            let mut ctx = create_ctx(dpy, cfg, ptr::null_mut(), ctx_attrs_43.as_ptr());
            if ctx.is_null() {
                let fallback = [EGL_NONE];
                ctx = create_ctx(dpy, cfg, ptr::null_mut(), fallback.as_ptr());
            }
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
            eprintln!("[glassbone-d3d11] Mesa EGL/GL 4.3 backend active: {rstr} / {vstr}");

            let mut be = Self {
                dpy,
                ctx,
                surf,
                make_current,
                viewport: core::mem::transmute(gl_sym("glViewport")),
                scissor: core::mem::transmute(gl_sym("glScissor")),
                enable: core::mem::transmute(gl_sym("glEnable")),
                disable: core::mem::transmute(gl_sym("glDisable")),
                clear_buffer_fv: core::mem::transmute(gl_sym("glClearBufferfv")),
                clear_buffer_fi: core::mem::transmute(gl_sym("glClearBufferfi")),
                clear_buffer_iv: core::mem::transmute(gl_sym("glClearBufferiv")),
                read_pixels: core::mem::transmute(gl_sym("glReadPixels")),
                flush: core::mem::transmute(gl_sym("glFlush")),
                pixel_store_i: core::mem::transmute(gl_sym("glPixelStorei")),
                gen_textures: core::mem::transmute(gl_sym("glGenTextures")),
                delete_textures: core::mem::transmute(gl_sym("glDeleteTextures")),
                active_texture: core::mem::transmute(gl_sym("glActiveTexture")),
                bind_texture: core::mem::transmute(gl_sym("glBindTexture")),
                tex_param_i: core::mem::transmute(gl_sym("glTexParameteri")),
                tex_image_2d: core::mem::transmute(gl_sym("glTexImage2D")),
                tex_sub_image_2d: core::mem::transmute(gl_sym("glTexSubImage2D")),
                gen_mipmap: core::mem::transmute(gl_sym("glGenerateMipmap")),
                gen_samplers: core::mem::transmute(gl_sym("glGenSamplers")),
                delete_samplers: core::mem::transmute(gl_sym("glDeleteSamplers")),
                bind_sampler: core::mem::transmute(gl_sym("glBindSampler")),
                sampler_param_i: core::mem::transmute(gl_sym("glSamplerParameteri")),
                sampler_param_fv: core::mem::transmute(gl_sym("glSamplerParameterfv")),
                bind_image_texture: core::mem::transmute(gl_sym("glBindImageTexture")),
                gen_fbos: core::mem::transmute(gl_sym("glGenFramebuffers")),
                bind_fbo: core::mem::transmute(gl_sym("glBindFramebuffer")),
                fbo_tex_2d: core::mem::transmute(gl_sym("glFramebufferTexture2D")),
                draw_buffers: core::mem::transmute(gl_sym("glDrawBuffers")),
                blit_fbo: core::mem::transmute(gl_sym("glBlitFramebuffer")),
                gen_buffers: core::mem::transmute(gl_sym("glGenBuffers")),
                delete_buffers: core::mem::transmute(gl_sym("glDeleteBuffers")),
                bind_buffer: core::mem::transmute(gl_sym("glBindBuffer")),
                bind_buffer_base: core::mem::transmute(gl_sym("glBindBufferBase")),
                buffer_data: core::mem::transmute(gl_sym("glBufferData")),
                copy_buffer_sub_data: core::mem::transmute(gl_sym("glCopyBufferSubData")),
                gen_vaos: core::mem::transmute(gl_sym("glGenVertexArrays")),
                bind_vao: core::mem::transmute(gl_sym("glBindVertexArray")),
                enable_attrib: core::mem::transmute(gl_sym("glEnableVertexAttribArray")),
                disable_attrib: core::mem::transmute(gl_sym("glDisableVertexAttribArray")),
                attrib_ptr: core::mem::transmute(gl_sym("glVertexAttribPointer")),
                attrib_iptr: core::mem::transmute(gl_sym("glVertexAttribIPointer")),
                attrib_divisor: core::mem::transmute(gl_sym("glVertexAttribDivisor")),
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
                draw_arrays: core::mem::transmute(gl_sym("glDrawArrays")),
                draw_arrays_inst: core::mem::transmute(gl_sym("glDrawArraysInstanced")),
                draw_elems_base: core::mem::transmute(gl_sym("glDrawElementsBaseVertex")),
                draw_elems_inst_base: core::mem::transmute(gl_sym(
                    "glDrawElementsInstancedBaseVertex",
                )),
                dispatch_compute: core::mem::transmute(gl_sym("glDispatchCompute")),
                memory_barrier: core::mem::transmute(gl_sym("glMemoryBarrier")),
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
                work_fbo: 0,
                read_fbo: 0,
                default_tex_2d: 0,
            };

            (be.gen_vaos)(1, &mut be.vao);
            (be.bind_vao)(be.vao);
            (be.gen_fbos)(1, &mut be.work_fbo);
            (be.gen_fbos)(1, &mut be.read_fbo);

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
            Some(be)
        }
    }

    fn ensure_current(&self) {
        unsafe {
            (self.make_current)(self.dpy, self.surf, self.surf, self.ctx);
        }
    }

    fn compile_gl_shader(&self, stage: u32, src: &str) -> Result<u32, String> {
        unsafe {
            let sh = (self.create_shader)(stage);
            let cs = CString::new(src).map_err(|e| e.to_string())?;
            let p = cs.as_ptr();
            (self.shader_source)(sh, 1, &p, ptr::null());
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

    fn link_graphics_program(&self, vs_src: &str, ps_src: &str) -> Result<u32, String> {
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

    fn link_compute_program(&self, cs_src: &str) -> Result<u32, String> {
        let cs = self.compile_gl_shader(GL_COMPUTE_SHADER, cs_src)?;
        unsafe {
            let prog = (self.create_program)();
            (self.attach_shader)(prog, cs);
            (self.link_program)(prog);
            (self.delete_shader)(cs);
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
                return Err(format!("CS link: {msg}"));
            }
            Ok(prog)
        }
    }
}

/* ---------------- DXGI Format & State Conversion Helpers ---------------- */

#[allow(dead_code)]
#[derive(Clone, Copy)]
struct GlFormatInfo {
    internal: u32,
    format: u32,
    ty: u32,
    bpp: u32,
    is_depth: bool,
    has_stencil: bool,
}

fn dxgi_format_to_gl(fmt: u32) -> GlFormatInfo {
    match fmt {
        // DXGI_FORMAT_R32G32B32A32_FLOAT (2)
        2 => GlFormatInfo {
            internal: GL_RGBA32F,
            format: GL_RGBA,
            ty: GL_FLOAT,
            bpp: 16,
            is_depth: false,
            has_stencil: false,
        },
        // DXGI_FORMAT_R32G32B32A32_UINT (3)
        3 => GlFormatInfo {
            internal: GL_RGBA32UI,
            format: GL_RGBA,
            ty: GL_UNSIGNED_INT,
            bpp: 16,
            is_depth: false,
            has_stencil: false,
        },
        // DXGI_FORMAT_R16G16B16A16_FLOAT (10)
        10 => GlFormatInfo {
            internal: GL_RGBA16F,
            format: GL_RGBA,
            ty: GL_HALF_FLOAT,
            bpp: 8,
            is_depth: false,
            has_stencil: false,
        },
        // DXGI_FORMAT_R32G32_FLOAT (16)
        16 => GlFormatInfo {
            internal: GL_RG32F,
            format: GL_RG,
            ty: GL_FLOAT,
            bpp: 8,
            is_depth: false,
            has_stencil: false,
        },
        // DXGI_FORMAT_R8G8B8A8_UNORM (28) / TYPELESS (27)
        27 | 28 => GlFormatInfo {
            internal: GL_RGBA8,
            format: GL_RGBA,
            ty: GL_UNSIGNED_BYTE,
            bpp: 4,
            is_depth: false,
            has_stencil: false,
        },
        // DXGI_FORMAT_R8G8B8A8_UNORM_SRGB (29)
        29 => GlFormatInfo {
            internal: GL_SRGB8_ALPHA8,
            format: GL_RGBA,
            ty: GL_UNSIGNED_BYTE,
            bpp: 4,
            is_depth: false,
            has_stencil: false,
        },
        // DXGI_FORMAT_R16G16_FLOAT (34)
        34 => GlFormatInfo {
            internal: GL_RG16F,
            format: GL_RG,
            ty: GL_HALF_FLOAT,
            bpp: 4,
            is_depth: false,
            has_stencil: false,
        },
        // DXGI_FORMAT_D32_FLOAT (40)
        40 => GlFormatInfo {
            internal: GL_DEPTH_COMPONENT32F,
            format: GL_DEPTH_COMPONENT,
            ty: GL_FLOAT,
            bpp: 4,
            is_depth: true,
            has_stencil: false,
        },
        // DXGI_FORMAT_R32_FLOAT (41)
        41 => GlFormatInfo {
            internal: GL_R32F,
            format: GL_RED,
            ty: GL_FLOAT,
            bpp: 4,
            is_depth: false,
            has_stencil: false,
        },
        // DXGI_FORMAT_R32_UINT (42)
        42 => GlFormatInfo {
            internal: GL_R32UI,
            format: GL_RED,
            ty: GL_UNSIGNED_INT,
            bpp: 4,
            is_depth: false,
            has_stencil: false,
        },
        // DXGI_FORMAT_D24_UNORM_S8_UINT (45) / R24G8_TYPELESS (44)
        44 | 45 => GlFormatInfo {
            internal: GL_DEPTH24_STENCIL8,
            format: GL_DEPTH_STENCIL,
            ty: GL_UNSIGNED_INT_24_8,
            bpp: 4,
            is_depth: true,
            has_stencil: true,
        },
        // DXGI_FORMAT_R8G8_UNORM (49)
        49 => GlFormatInfo {
            internal: GL_RG8,
            format: GL_RG,
            ty: GL_UNSIGNED_BYTE,
            bpp: 2,
            is_depth: false,
            has_stencil: false,
        },
        // DXGI_FORMAT_R16_FLOAT (54)
        54 => GlFormatInfo {
            internal: GL_R16F,
            format: GL_RED,
            ty: GL_HALF_FLOAT,
            bpp: 2,
            is_depth: false,
            has_stencil: false,
        },
        // DXGI_FORMAT_R8_UNORM (61) / A8_UNORM (65)
        61 | 65 => GlFormatInfo {
            internal: GL_R8,
            format: GL_RED,
            ty: GL_UNSIGNED_BYTE,
            bpp: 1,
            is_depth: false,
            has_stencil: false,
        },
        // DXGI_FORMAT_B8G8R8A8_UNORM (87) / B8G8R8X8_UNORM (88) / TYPELESS (90)
        87 | 88 | 90 => GlFormatInfo {
            internal: GL_RGBA8,
            format: GL_BGRA,
            ty: GL_UNSIGNED_BYTE,
            bpp: 4,
            is_depth: false,
            has_stencil: false,
        },
        // DXGI_FORMAT_B8G8R8A8_UNORM_SRGB (91)
        91 => GlFormatInfo {
            internal: GL_SRGB8_ALPHA8,
            format: GL_BGRA,
            ty: GL_UNSIGNED_BYTE,
            bpp: 4,
            is_depth: false,
            has_stencil: false,
        },
        _ => GlFormatInfo {
            internal: GL_RGBA8,
            format: GL_RGBA,
            ty: GL_UNSIGNED_BYTE,
            bpp: 4,
            is_depth: false,
            has_stencil: false,
        },
    }
}

/// Map DXGI_FORMAT to `(components, gl_type, normalized, is_integer)`.
fn dxgi_vertex_format(fmt: u32) -> (i32, u32, bool, bool) {
    match fmt {
        2 => (4, GL_FLOAT, false, false),          // R32G32B32A32_FLOAT
        3 => (4, GL_UNSIGNED_INT, false, true),    // R32G32B32A32_UINT
        4 => (4, GL_INT, false, true),             // R32G32B32A32_SINT
        6 => (3, GL_FLOAT, false, false),          // R32G32B32_FLOAT
        7 => (3, GL_UNSIGNED_INT, false, true),    // R32G32B32_UINT
        8 => (3, GL_INT, false, true),             // R32G32B32_SINT
        10 => (4, GL_HALF_FLOAT, false, false),    // R16G16B16A16_FLOAT
        11 => (4, GL_UNSIGNED_SHORT, true, false), // R16G16B16A16_UNORM
        13 => (4, GL_SHORT, true, false),          // R16G16B16A16_SNORM
        16 => (2, GL_FLOAT, false, false),         // R32G32_FLOAT
        17 => (2, GL_UNSIGNED_INT, false, true),   // R32G32_UINT
        18 => (2, GL_INT, false, true),            // R32G32_SINT
        28 => (4, GL_UNSIGNED_BYTE, true, false),  // R8G8B8A8_UNORM
        30 => (4, GL_UNSIGNED_BYTE, false, true),  // R8G8B8A8_UINT
        31 => (4, GL_BYTE, true, false),           // R8G8B8A8_SNORM
        34 => (2, GL_HALF_FLOAT, false, false),    // R16G16_FLOAT
        35 => (2, GL_UNSIGNED_SHORT, true, false), // R16G16_UNORM
        41 => (1, GL_FLOAT, false, false),         // R32_FLOAT
        42 => (1, GL_UNSIGNED_INT, false, true),   // R32_UINT
        43 => (1, GL_INT, false, true),            // R32_SINT
        49 => (2, GL_UNSIGNED_BYTE, true, false),  // R8G8_UNORM
        61 => (1, GL_UNSIGNED_BYTE, true, false),  // R8_UNORM
        87 => (4, GL_UNSIGNED_BYTE, true, false),  // B8G8R8A8_UNORM
        _ => (4, GL_FLOAT, false, false),
    }
}

fn d3d11_cmp_to_gl(c: u32) -> u32 {
    match c {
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

fn d3d11_blend_to_gl(b: u32) -> u32 {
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

fn d3d11_blend_op_to_gl(op: u32) -> u32 {
    match op {
        1 => GL_FUNC_ADD,
        2 => GL_FUNC_SUBTRACT,
        3 => GL_FUNC_REVERSE_SUBTRACT,
        4 => GL_MIN,
        5 => GL_MAX,
        _ => GL_FUNC_ADD,
    }
}

fn d3d11_addr_to_gl(a: u32) -> i32 {
    match a {
        1 => GL_REPEAT,
        2 => GL_MIRRORED_REPEAT,
        3 => GL_CLAMP_TO_EDGE,
        4 => GL_CLAMP_TO_BORDER,
        _ => GL_CLAMP_TO_EDGE,
    }
}

fn d3d11_topology_to_gl(topo: u32) -> u32 {
    match topo {
        1 => GL_POINTS,
        2 => GL_LINES,
        3 => GL_LINE_STRIP,
        4 => GL_TRIANGLES,
        5 => GL_TRIANGLE_STRIP,
        _ => GL_TRIANGLES,
    }
}

/* ---------------- D3D11 Device & Resource State ---------------- */

#[allow(dead_code)]
struct D3d11Resource {
    dim: u32,
    format: u32,
    width: u32,
    height: u32,
    depth: u32,
    mip_levels: u32,
    bind_flags: u32,
    row_pitch: u32,
    cpu_data: Box<[u8]>,
    gl_buf: u32,
    gl_tex: u32,
    gl_target: u32,
    dirty_cpu: bool,
}

#[derive(Clone, Copy)]
struct D3d11View {
    res_id: u64,
    format: u32,
    mip_slice: u32,
}

#[derive(Clone, Copy)]
struct InputElement {
    slot: u32,
    offset: u32,
    format: u32,
    step_rate: u32,
    register: u32,
    per_instance: bool,
}

#[derive(Clone, Copy)]
struct BlendStateDesc {
    enable: bool,
    src_color: u32,
    dst_color: u32,
    op_color: u32,
    src_alpha: u32,
    dst_alpha: u32,
    op_alpha: u32,
    write_mask: u8,
}

impl Default for BlendStateDesc {
    fn default() -> Self {
        Self {
            enable: false,
            src_color: 2,
            dst_color: 1,
            op_color: 1,
            src_alpha: 2,
            dst_alpha: 1,
            op_alpha: 1,
            write_mask: 0xF,
        }
    }
}

#[derive(Clone, Copy)]
struct DepthStencilStateDesc {
    depth_enable: bool,
    depth_write: bool,
    depth_func: u32,
    stencil_enable: bool,
}

impl Default for DepthStencilStateDesc {
    fn default() -> Self {
        Self {
            depth_enable: true,
            depth_write: true,
            depth_func: 2, // LESS
            stencil_enable: false,
        }
    }
}

#[derive(Clone, Copy)]
struct RasterizerStateDesc {
    fill_mode: u32,
    cull_mode: u32,
    front_ccw: bool,
    scissor_enable: bool,
}

impl Default for RasterizerStateDesc {
    fn default() -> Self {
        Self {
            fill_mode: 3, // SOLID
            cull_mode: 3, // BACK
            front_ccw: false,
            scissor_enable: false,
        }
    }
}

struct D3d11Shader {
    compiled: CompiledDxbc,
    compute_prog: u32,
}

struct D3d11Device {
    resources: HashMap<u64, D3d11Resource>,
    rtvs: HashMap<u64, D3d11View>,
    dsvs: HashMap<u64, D3d11View>,
    srvs: HashMap<u64, D3d11View>,
    uavs: HashMap<u64, D3d11View>,
    layouts: HashMap<u64, Vec<InputElement>>,
    blends: HashMap<u64, BlendStateDesc>,
    ds_states: HashMap<u64, DepthStencilStateDesc>,
    rast_states: HashMap<u64, RasterizerStateDesc>,
    samplers: HashMap<u64, u32>,
    shaders: HashMap<u64, D3d11Shader>,
    programs: HashMap<(u64, u64), Option<u32>>,

    // Pipeline bindings
    ia_layout: u64,
    ia_topology: u32,
    ia_vbs: [(u64, u32, u32); 16],
    ia_ib: (u64, u32, u32),
    vs_id: u64,
    ps_id: u64,
    cs_id: u64,
    vs_cbs: [u64; 14],
    ps_cbs: [u64; 14],
    cs_cbs: [u64; 14],
    vs_srvs: [u64; 16],
    ps_srvs: [u64; 16],
    cs_srvs: [u64; 16],
    vs_samplers: [u64; 16],
    ps_samplers: [u64; 16],
    cs_samplers: [u64; 16],
    cs_uavs: [u64; 8],
    rtv_slots: [u64; 8],
    num_rtvs: usize,
    dsv_slot: u64,
    viewports: [(f32, f32, f32, f32); 8],
    num_viewports: usize,
    scissors: [(i32, i32, i32, i32); 8],
    num_scissors: usize,
    blend_id: u64,
    blend_factor: [f32; 4],
    ds_id: u64,
    rast_id: u64,

    // Readback & diagnostics
    readback_buf: Vec<u32>,
    flip_buf: Vec<u32>,
    draw_calls: u64,
    clear_calls: u64,
    present_frames: u64,
}

impl D3d11Device {
    fn new() -> Self {
        Self {
            resources: HashMap::new(),
            rtvs: HashMap::new(),
            dsvs: HashMap::new(),
            srvs: HashMap::new(),
            uavs: HashMap::new(),
            layouts: HashMap::new(),
            blends: HashMap::new(),
            ds_states: HashMap::new(),
            rast_states: HashMap::new(),
            samplers: HashMap::new(),
            shaders: HashMap::new(),
            programs: HashMap::new(),
            ia_layout: 0,
            ia_topology: 4,
            ia_vbs: [(0, 0, 0); 16],
            ia_ib: (0, 57, 0),
            vs_id: 0,
            ps_id: 0,
            cs_id: 0,
            vs_cbs: [0; 14],
            ps_cbs: [0; 14],
            cs_cbs: [0; 14],
            vs_srvs: [0; 16],
            ps_srvs: [0; 16],
            cs_srvs: [0; 16],
            vs_samplers: [0; 16],
            ps_samplers: [0; 16],
            cs_samplers: [0; 16],
            cs_uavs: [0; 8],
            rtv_slots: [0; 8],
            num_rtvs: 0,
            dsv_slot: 0,
            viewports: [(0.0, 0.0, 1280.0, 720.0); 8],
            num_viewports: 0,
            scissors: [(0, 0, 1280, 720); 8],
            num_scissors: 0,
            blend_id: 0,
            blend_factor: [1.0; 4],
            ds_id: 0,
            rast_id: 0,
            readback_buf: Vec::new(),
            flip_buf: Vec::new(),
            draw_calls: 0,
            clear_calls: 0,
            present_frames: 0,
        }
    }
}

struct UmdD3d11State {
    devices: HashMap<u64, D3d11Device>,
    gl: Option<Gl11Backend>,
    gl_tried: bool,
}

static UMD_D3D11: Mutex<Option<UmdD3d11State>> = Mutex::new(None);
static NEXT_ID: AtomicU64 = AtomicU64::new(0x5100_0001);

fn alloc_id() -> u64 {
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

fn with_umd11<R>(f: impl FnOnce(&mut UmdD3d11State) -> R) -> R {
    let mut g = UMD_D3D11.lock().unwrap_or_else(|e| e.into_inner());
    let st = g.get_or_insert_with(|| UmdD3d11State {
        devices: HashMap::new(),
        gl: None,
        gl_tried: false,
    });
    f(st)
}

fn ensure_gl(st: &mut UmdD3d11State) -> Option<&Gl11Backend> {
    if !st.gl_tried {
        st.gl_tried = true;
        st.gl = Gl11Backend::init();
    }
    if let Some(gl) = st.gl.as_ref() {
        gl.ensure_current();
        Some(gl)
    } else {
        None
    }
}

#[inline]
unsafe fn read_drv_id(h: *const c_void) -> u64 {
    if h.is_null() {
        0
    } else {
        unsafe { *(h as *const u64) }
    }
}

#[inline]
unsafe fn write_drv_id(h: *mut c_void, id: u64) {
    if !h.is_null() {
        unsafe { *(h as *mut u64) = id };
    }
}

fn sync_resource_to_gl(gl: &Gl11Backend, res: &mut D3d11Resource) {
    if res.dim == 1 || res.dim == 6 {
        // Buffer
        if res.gl_buf == 0 {
            unsafe { (gl.gen_buffers)(1, &mut res.gl_buf) };
            res.dirty_cpu = true;
        }
        if res.dirty_cpu {
            let target = if (res.bind_flags & 0x04) != 0 {
                GL_UNIFORM_BUFFER
            } else if (res.bind_flags & 0x02) != 0 {
                GL_ELEMENT_ARRAY_BUFFER
            } else {
                GL_ARRAY_BUFFER
            };
            unsafe {
                (gl.bind_buffer)(target, res.gl_buf);
                (gl.buffer_data)(
                    target,
                    res.cpu_data.len() as isize,
                    res.cpu_data.as_ptr() as *const c_void,
                    GL_DYNAMIC_DRAW,
                );
            }
            res.dirty_cpu = false;
        }
    } else {
        // Texture2D / 1D / 3D / Cube
        let fi = dxgi_format_to_gl(res.format);
        if res.gl_tex == 0 {
            let target = match res.dim {
                2 => GL_TEXTURE_1D,
                4 => GL_TEXTURE_3D,
                5 => GL_TEXTURE_CUBE_MAP,
                _ => GL_TEXTURE_2D,
            };
            res.gl_target = target;
            unsafe {
                (gl.gen_textures)(1, &mut res.gl_tex);
                (gl.bind_texture)(GL_TEXTURE_2D, res.gl_tex);
                (gl.tex_param_i)(GL_TEXTURE_2D, GL_TEXTURE_MIN_FILTER, GL_LINEAR);
                (gl.tex_param_i)(GL_TEXTURE_2D, GL_TEXTURE_MAG_FILTER, GL_LINEAR);
                (gl.pixel_store_i)(GL_UNPACK_ALIGNMENT, 1);
                (gl.pixel_store_i)(GL_UNPACK_ROW_LENGTH, 0);
                let data_ptr = if res.cpu_data.len()
                    >= (res.width as usize) * (res.height as usize) * (fi.bpp as usize)
                {
                    res.cpu_data.as_ptr() as *const c_void
                } else {
                    ptr::null()
                };
                (gl.tex_image_2d)(
                    GL_TEXTURE_2D,
                    0,
                    fi.internal as i32,
                    res.width.max(1) as i32,
                    res.height.max(1) as i32,
                    0,
                    fi.format,
                    fi.ty,
                    data_ptr,
                );
            }
            res.dirty_cpu = false;
        } else if res.dirty_cpu {
            let needed = (res.width as usize) * (res.height as usize) * (fi.bpp as usize);
            if res.cpu_data.len() >= needed {
                unsafe {
                    (gl.bind_texture)(GL_TEXTURE_2D, res.gl_tex);
                    (gl.pixel_store_i)(GL_UNPACK_ALIGNMENT, 1);
                    (gl.pixel_store_i)(GL_UNPACK_ROW_LENGTH, 0);
                    (gl.tex_sub_image_2d)(
                        GL_TEXTURE_2D,
                        0,
                        0,
                        0,
                        res.width.max(1) as i32,
                        res.height.max(1) as i32,
                        fi.format,
                        fi.ty,
                        res.cpu_data.as_ptr() as *const c_void,
                    );
                }
            }
            res.dirty_cpu = false;
        }
    }
}

fn bind_render_targets(gl: &Gl11Backend, dev: &mut D3d11Device) -> (u32, u32) {
    let mut rt_w = 1280u32;
    let mut rt_h = 720u32;
    let mut draw_bufs = [0u32; 8];
    let mut draw_cnt = 0usize;

    unsafe { (gl.bind_fbo)(GL_FRAMEBUFFER, gl.work_fbo) };
    for i in 0..8usize {
        let rtv_id = if i < dev.num_rtvs {
            dev.rtv_slots[i]
        } else {
            0
        };
        let res_id = dev.rtvs.get(&rtv_id).map(|v| v.res_id).unwrap_or(0);
        let mip = dev
            .rtvs
            .get(&rtv_id)
            .map(|v| v.mip_slice as i32)
            .unwrap_or(0);
        if res_id != 0
            && let Some(res) = dev.resources.get_mut(&res_id)
        {
            sync_resource_to_gl(gl, res);
            if draw_cnt == 0 {
                rt_w = res.width.max(1);
                rt_h = res.height.max(1);
            }
            unsafe {
                (gl.fbo_tex_2d)(
                    GL_FRAMEBUFFER,
                    GL_COLOR_ATTACHMENT0 + i as u32,
                    GL_TEXTURE_2D,
                    res.gl_tex,
                    mip,
                );
            }
            draw_bufs[draw_cnt] = GL_COLOR_ATTACHMENT0 + i as u32;
            draw_cnt += 1;
        } else {
            unsafe {
                (gl.fbo_tex_2d)(
                    GL_FRAMEBUFFER,
                    GL_COLOR_ATTACHMENT0 + i as u32,
                    GL_TEXTURE_2D,
                    0,
                    0,
                );
            }
        }
    }

    if dev.dsv_slot != 0
        && let Some(view) = dev.dsvs.get(&dev.dsv_slot).copied()
        && let Some(res) = dev.resources.get_mut(&view.res_id)
    {
        sync_resource_to_gl(gl, res);
        let fi = dxgi_format_to_gl(if view.format != 0 {
            view.format
        } else {
            res.format
        });
        let att = if fi.has_stencil {
            GL_DEPTH_STENCIL_ATTACHMENT
        } else {
            GL_DEPTH_ATTACHMENT
        };
        unsafe {
            (gl.fbo_tex_2d)(
                GL_FRAMEBUFFER,
                att,
                GL_TEXTURE_2D,
                res.gl_tex,
                view.mip_slice as i32,
            );
        }
    } else {
        unsafe {
            (gl.fbo_tex_2d)(
                GL_FRAMEBUFFER,
                GL_DEPTH_STENCIL_ATTACHMENT,
                GL_TEXTURE_2D,
                0,
                0,
            );
        }
    }

    if draw_cnt > 0 {
        unsafe { (gl.draw_buffers)(draw_cnt as i32, draw_bufs.as_ptr()) };
    }
    (rt_w, rt_h)
}

fn prepare_draw_pipeline(gl: &Gl11Backend, dev: &mut D3d11Device) -> Option<u32> {
    let (rt_w, rt_h) = bind_render_targets(gl, dev);

    // Viewport & Scissor
    if dev.num_viewports > 0 {
        let (vx, vy, vw, vh) = dev.viewports[0];
        let gl_y = (rt_h as f32 - (vy + vh)).round() as i32;
        unsafe {
            (gl.viewport)(
                vx.round() as i32,
                gl_y,
                vw.round().max(1.0) as i32,
                vh.round().max(1.0) as i32,
            )
        };
    } else {
        unsafe { (gl.viewport)(0, 0, rt_w as i32, rt_h as i32) };
    }

    // Rasterizer state
    let rast = dev
        .rast_states
        .get(&dev.rast_id)
        .copied()
        .unwrap_or_default();
    unsafe {
        (gl.polygon_mode)(
            GL_FRONT_AND_BACK,
            if rast.fill_mode == 2 {
                GL_LINE_MODE
            } else {
                GL_FILL_MODE
            },
        );
        (gl.front_face)(if rast.front_ccw { GL_CCW } else { GL_CW });
        match rast.cull_mode {
            1 => (gl.disable)(GL_CULL_FACE),
            2 => {
                (gl.enable)(GL_CULL_FACE);
                (gl.cull_face)(GL_FRONT);
            }
            _ => {
                (gl.enable)(GL_CULL_FACE);
                (gl.cull_face)(GL_BACK);
            }
        }
        if rast.scissor_enable && dev.num_scissors > 0 {
            let (l, t, r, b) = dev.scissors[0];
            (gl.enable)(GL_SCISSOR_TEST);
            (gl.scissor)(l, (rt_h as i32) - b, (r - l).max(0), (b - t).max(0));
        } else {
            (gl.disable)(GL_SCISSOR_TEST);
        }
    }

    // Depth-stencil state
    let ds = dev.ds_states.get(&dev.ds_id).copied().unwrap_or_default();
    unsafe {
        if ds.depth_enable && dev.dsv_slot != 0 {
            (gl.enable)(GL_DEPTH_TEST);
            (gl.depth_func)(d3d11_cmp_to_gl(ds.depth_func));
            (gl.depth_mask)(u8::from(ds.depth_write));
        } else {
            (gl.disable)(GL_DEPTH_TEST);
            (gl.depth_mask)(0);
        }
        if ds.stencil_enable && dev.dsv_slot != 0 {
            (gl.enable)(GL_STENCIL_TEST);
        } else {
            (gl.disable)(GL_STENCIL_TEST);
        }
    }

    // Blend state
    let blend = dev.blends.get(&dev.blend_id).copied().unwrap_or_default();
    unsafe {
        if blend.enable {
            (gl.enable)(GL_BLEND);
            (gl.blend_func_sep)(
                d3d11_blend_to_gl(blend.src_color),
                d3d11_blend_to_gl(blend.dst_color),
                d3d11_blend_to_gl(blend.src_alpha),
                d3d11_blend_to_gl(blend.dst_alpha),
            );
            (gl.blend_eq_sep)(
                d3d11_blend_op_to_gl(blend.op_color),
                d3d11_blend_op_to_gl(blend.op_alpha),
            );
            (gl.blend_color)(
                dev.blend_factor[0],
                dev.blend_factor[1],
                dev.blend_factor[2],
                dev.blend_factor[3],
            );
        } else {
            (gl.disable)(GL_BLEND);
        }
        (gl.color_mask)(
            u8::from((blend.write_mask & 1) != 0),
            u8::from((blend.write_mask & 2) != 0),
            u8::from((blend.write_mask & 4) != 0),
            u8::from((blend.write_mask & 8) != 0),
        );
    }

    // Link or fetch cached (VS, PS) GL program
    let key = (dev.vs_id, dev.ps_id);
    if !dev.programs.contains_key(&key) {
        let vs_src = dev.shaders.get(&dev.vs_id).map(|s| s.compiled.glsl.clone());
        let ps_src = dev.shaders.get(&dev.ps_id).map(|s| s.compiled.glsl.clone());
        let linked = match (vs_src, ps_src) {
            (Some(v), Some(p)) => match gl.link_graphics_program(&v, &p) {
                Ok(prog) => Some(prog),
                Err(e) => {
                    eprintln!(
                        "[glassbone-d3d11] shader link error: {e}\n--- VS ---\n{v}\n--- PS ---\n{p}"
                    );
                    None
                }
            },
            (Some(v), None) => {
                let dummy_ps = "#version 430 core\nvoid main() {}\n";
                gl.link_graphics_program(&v, dummy_ps).ok()
            }
            _ => None,
        };
        dev.programs.insert(key, linked);
    }
    let prog = dev.programs.get(&key).copied().flatten()?;
    unsafe { (gl.use_program)(prog) };

    // Bind VS & PS constant buffers
    for slot in 0..14usize {
        if dev.vs_cbs[slot] != 0
            && let Some(res) = dev.resources.get_mut(&dev.vs_cbs[slot])
        {
            sync_resource_to_gl(gl, res);
            unsafe {
                (gl.bind_buffer_base)(
                    GL_UNIFORM_BUFFER,
                    VS_CB_BINDING_BASE + slot as u32,
                    res.gl_buf,
                )
            };
        }
        if dev.ps_cbs[slot] != 0
            && let Some(res) = dev.resources.get_mut(&dev.ps_cbs[slot])
        {
            sync_resource_to_gl(gl, res);
            unsafe {
                (gl.bind_buffer_base)(
                    GL_UNIFORM_BUFFER,
                    PS_CB_BINDING_BASE + slot as u32,
                    res.gl_buf,
                )
            };
        }
    }

    // Bind PS & VS SRVs + samplers
    for slot in 0..16usize {
        if dev.ps_srvs[slot] != 0
            && let Some(view) = dev.srvs.get(&dev.ps_srvs[slot]).copied()
            && let Some(res) = dev.resources.get_mut(&view.res_id)
        {
            sync_resource_to_gl(gl, res);
            let unit = PS_TEX_UNIT_BASE + slot as u32;
            unsafe {
                (gl.active_texture)(GL_TEXTURE0 + unit);
                (gl.bind_texture)(GL_TEXTURE_2D, res.gl_tex);
                let gl_samp = dev
                    .samplers
                    .get(&dev.ps_samplers[slot])
                    .copied()
                    .unwrap_or(0);
                (gl.bind_sampler)(unit, gl_samp);
            }
        }
        if dev.vs_srvs[slot] != 0
            && let Some(view) = dev.srvs.get(&dev.vs_srvs[slot]).copied()
            && let Some(res) = dev.resources.get_mut(&view.res_id)
        {
            sync_resource_to_gl(gl, res);
            let unit = VS_TEX_UNIT_BASE + slot as u32;
            unsafe {
                (gl.active_texture)(GL_TEXTURE0 + unit);
                (gl.bind_texture)(GL_TEXTURE_2D, res.gl_tex);
                let gl_samp = dev
                    .samplers
                    .get(&dev.vs_samplers[slot])
                    .copied()
                    .unwrap_or(0);
                (gl.bind_sampler)(unit, gl_samp);
            }
        }
    }

    // Bind Vertex Array & Input Layout attributes
    unsafe {
        (gl.bind_vao)(gl.vao);
        for loc in 0..16u32 {
            (gl.disable_attrib)(loc);
        }
    }
    if let Some(elems) = dev.layouts.get(&dev.ia_layout).cloned() {
        for el in elems {
            let slot = (el.slot as usize).min(15);
            let (vb_id, stride, vb_off) = dev.ia_vbs[slot];
            if vb_id == 0 {
                continue;
            }
            if let Some(res) = dev.resources.get_mut(&vb_id) {
                sync_resource_to_gl(gl, res);
                let (comps, gl_ty, norm, is_int) = dxgi_vertex_format(el.format);
                let byte_off = (vb_off + el.offset) as usize;
                unsafe {
                    (gl.bind_buffer)(GL_ARRAY_BUFFER, res.gl_buf);
                    (gl.enable_attrib)(el.register);
                    if is_int {
                        (gl.attrib_iptr)(
                            el.register,
                            comps,
                            gl_ty,
                            stride as i32,
                            byte_off as *const c_void,
                        );
                    } else {
                        (gl.attrib_ptr)(
                            el.register,
                            comps,
                            gl_ty,
                            u8::from(norm),
                            stride as i32,
                            byte_off as *const c_void,
                        );
                    }
                    (gl.attrib_divisor)(
                        el.register,
                        if el.per_instance { el.step_rate } else { 0 },
                    );
                }
            }
        }
    }

    Some(prog)
}

/* ---------------- D3D11 DDI Device Function Callbacks ---------------- */

unsafe extern "win64" fn ddi_noop(_hdev: *mut c_void) {
    let _g = SudGuard::enter();
}

unsafe extern "win64" fn ddi_calc_private_8(_hdev: *mut c_void, _p: *const c_void) -> usize {
    let _g = SudGuard::enter();
    8
}

unsafe extern "win64" fn ddi_calc_private_shader(
    _hdev: *mut c_void,
    _code: *const u32,
    _sigs: *const c_void,
) -> usize {
    let _g = SudGuard::enter();
    8
}

unsafe extern "win64" fn ddi_calc_private_gs_so(
    _hdev: *mut c_void,
    _code: *const u32,
    _so: *const c_void,
) -> usize {
    let _g = SudGuard::enter();
    8
}

unsafe extern "win64" fn ddi_calc_private_deferred_ctx(
    _hdev: *mut c_void,
    _p: *const c_void,
) -> usize {
    let _g = SudGuard::enter();
    8
}

unsafe extern "win64" fn ddi_calc_deferred_handle_size(
    _hdev: *mut c_void,
    _ty: u32,
    _drv: *mut c_void,
) -> usize {
    let _g = SudGuard::enter();
    8
}

unsafe extern "win64" fn ddi_check_deferred_handle_sizes(
    _hdev: *mut c_void,
    p_num: *mut u32,
    _p_sizes: *mut c_void,
) {
    let _g = SudGuard::enter();
    if !p_num.is_null() {
        unsafe { *p_num = 0 };
    }
}

unsafe extern "win64" fn ddi_resource_is_staging_busy(
    _hdev: *mut c_void,
    _hres: *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    0
}

unsafe extern "win64" fn ddi_create_resource(
    hdev: *mut c_void,
    p_create: *const u8,
    hres: *mut c_void,
    _hrt_res: *mut c_void,
) {
    let _g = SudGuard::enter();
    if p_create.is_null() {
        return;
    }
    let dev_id = unsafe { read_drv_id(hdev) };
    let res_id = alloc_id();
    unsafe { write_drv_id(hres, res_id) };

    unsafe {
        let mip_ptr = *(p_create as *const *const u32);
        let init_ptr = *(p_create.add(8) as *const *const u8);
        let dim = *(p_create.add(16) as *const u32);
        let bind_flags = *(p_create.add(24) as *const u32);
        let format = *(p_create.add(36) as *const u32);
        let mip_levels = (*(p_create.add(48) as *const u32)).max(1);
        let (width, height, depth) = if !mip_ptr.is_null() {
            (
                (*mip_ptr).max(1),
                (*mip_ptr.add(1)).max(1),
                (*mip_ptr.add(2)).max(1),
            )
        } else {
            (1, 1, 1)
        };

        let fi = dxgi_format_to_gl(format);
        let (row_pitch, byte_size) = if dim == 1 || dim == 6 {
            (width, width as usize)
        } else {
            let rp = width.saturating_mul(fi.bpp);
            let bs = (rp as usize)
                .saturating_mul(height as usize)
                .saturating_mul(depth as usize);
            (rp, bs.max(4))
        };

        let mut cpu_data = vec![0u8; byte_size].into_boxed_slice();
        if !init_ptr.is_null() {
            let sys_mem = *(init_ptr as *const *const u8);
            let sys_pitch = *(init_ptr.add(8) as *const u32) as usize;
            if !sys_mem.is_null() {
                if dim == 1 || dim == 6 {
                    ptr::copy_nonoverlapping(sys_mem, cpu_data.as_mut_ptr(), byte_size);
                } else {
                    let dst_pitch = row_pitch as usize;
                    let src_pitch = if sys_pitch == 0 { dst_pitch } else { sys_pitch };
                    let copy_row = dst_pitch.min(src_pitch);
                    for y in 0..(height as usize) {
                        let dst_off = y * dst_pitch;
                        if dst_off + copy_row <= cpu_data.len() {
                            ptr::copy_nonoverlapping(
                                sys_mem.add(y * src_pitch),
                                cpu_data.as_mut_ptr().add(dst_off),
                                copy_row,
                            );
                        }
                    }
                }
            }
        }

        with_umd11(|st| {
            if let Some(dev) = st.devices.get_mut(&dev_id) {
                dev.resources.insert(
                    res_id,
                    D3d11Resource {
                        dim,
                        format,
                        width,
                        height,
                        depth,
                        mip_levels,
                        bind_flags,
                        row_pitch,
                        cpu_data,
                        gl_buf: 0,
                        gl_tex: 0,
                        gl_target: GL_TEXTURE_2D,
                        dirty_cpu: true,
                    },
                );
            }
        });
    }
}

unsafe extern "win64" fn ddi_destroy_resource(hdev: *mut c_void, hres: *mut c_void) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let res_id = unsafe { read_drv_id(hres) };
    with_umd11(|st| {
        let removed = st
            .devices
            .get_mut(&dev_id)
            .and_then(|d| d.resources.remove(&res_id));
        if let Some(res) = removed
            && let Some(gl) = ensure_gl(st)
        {
            unsafe {
                if res.gl_buf != 0 {
                    (gl.delete_buffers)(1, &res.gl_buf);
                }
                if res.gl_tex != 0 {
                    (gl.delete_textures)(1, &res.gl_tex);
                }
            }
        }
    });
}

unsafe extern "win64" fn ddi_resource_map(
    hdev: *mut c_void,
    hres: *mut c_void,
    _subresource: u32,
    _map_type: u32,
    _map_flags: u32,
    p_mapped: *mut u8,
) {
    let _g = SudGuard::enter();
    if p_mapped.is_null() {
        return;
    }
    let dev_id = unsafe { read_drv_id(hdev) };
    let res_id = unsafe { read_drv_id(hres) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id)
            && let Some(res) = dev.resources.get_mut(&res_id)
        {
            let ptr_val = res.cpu_data.as_mut_ptr() as usize;
            let row_pitch = res.row_pitch;
            let depth_pitch = res.cpu_data.len() as u32;
            res.dirty_cpu = true;
            unsafe {
                *(p_mapped as *mut usize) = ptr_val;
                *(p_mapped.add(8) as *mut u32) = row_pitch;
                *(p_mapped.add(12) as *mut u32) = depth_pitch;
            }
        }
    });
}

unsafe extern "win64" fn ddi_resource_unmap(
    hdev: *mut c_void,
    hres: *mut c_void,
    _subresource: u32,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let res_id = unsafe { read_drv_id(hres) };
    with_umd11(|st| {
        let mut gl_res = None;
        if let Some(dev) = st.devices.get_mut(&dev_id)
            && let Some(res) = dev.resources.get_mut(&res_id)
        {
            res.dirty_cpu = true;
            gl_res = Some(res_id);
        }
        if let Some(rid) = gl_res
            && let Some(gl) = ensure_gl(st)
        {
            let gl_ptr = gl as *const Gl11Backend;
            if let Some(dev) = st.devices.get_mut(&dev_id)
                && let Some(res) = dev.resources.get_mut(&rid)
            {
                sync_resource_to_gl(unsafe { &*gl_ptr }, res);
            }
        }
    });
}

unsafe extern "win64" fn ddi_resource_update_subresource_up(
    hdev: *mut c_void,
    h_dst_res: *mut c_void,
    _dst_subres: u32,
    p_dst_box: *const u32,
    p_sys_mem_up: *const u8,
    row_pitch: u32,
    _depth_pitch: u32,
) {
    let _g = SudGuard::enter();
    if p_sys_mem_up.is_null() {
        return;
    }
    let dev_id = unsafe { read_drv_id(hdev) };
    let res_id = unsafe { read_drv_id(h_dst_res) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id)
            && let Some(res) = dev.resources.get_mut(&res_id)
        {
            if res.dim == 1 || res.dim == 6 {
                let (start, len) = if !p_dst_box.is_null() {
                    let l = unsafe { *p_dst_box } as usize;
                    let r = unsafe { *p_dst_box.add(3) } as usize;
                    (l, r.saturating_sub(l))
                } else {
                    (0, res.cpu_data.len())
                };
                let copy_n = len.min(res.cpu_data.len().saturating_sub(start));
                if copy_n > 0 {
                    unsafe {
                        ptr::copy_nonoverlapping(
                            p_sys_mem_up,
                            res.cpu_data.as_mut_ptr().add(start),
                            copy_n,
                        );
                    }
                }
            } else {
                let dst_pitch = res.row_pitch as usize;
                let src_pitch = if row_pitch == 0 {
                    dst_pitch
                } else {
                    row_pitch as usize
                };
                let copy_row = dst_pitch.min(src_pitch);
                for y in 0..(res.height as usize) {
                    let off = y * dst_pitch;
                    if off + copy_row <= res.cpu_data.len() {
                        unsafe {
                            ptr::copy_nonoverlapping(
                                p_sys_mem_up.add(y * src_pitch),
                                res.cpu_data.as_mut_ptr().add(off),
                                copy_row,
                            );
                        }
                    }
                }
            }
            res.dirty_cpu = true;
        }
    });
}

unsafe extern "win64" fn ddi_resource_copy(
    hdev: *mut c_void,
    h_dst: *mut c_void,
    h_src: *mut c_void,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let dst_id = unsafe { read_drv_id(h_dst) };
    let src_id = unsafe { read_drv_id(h_src) };
    if dst_id == 0 || src_id == 0 || dst_id == src_id {
        return;
    }
    with_umd11(|st| {
        let Some(gl) = ensure_gl(st) else {
            return;
        };
        let gl_ptr = gl as *const Gl11Backend;
        let gl_ref = unsafe { &*gl_ptr };
        let Some(dev) = st.devices.get_mut(&dev_id) else {
            return;
        };
        let src_info = dev.resources.get_mut(&src_id).map(|r| {
            sync_resource_to_gl(gl_ref, r);
            (
                r.dim,
                r.gl_buf,
                r.gl_tex,
                r.width,
                r.height,
                r.cpu_data.len(),
            )
        });
        let dst_info = dev.resources.get_mut(&dst_id).map(|r| {
            sync_resource_to_gl(gl_ref, r);
            (
                r.dim,
                r.gl_buf,
                r.gl_tex,
                r.width,
                r.height,
                r.cpu_data.len(),
            )
        });
        if let (Some(s), Some(d)) = (src_info, dst_info) {
            if (s.0 == 1 || s.0 == 6) && (d.0 == 1 || d.0 == 6) && s.1 != 0 && d.1 != 0 {
                let sz = s.5.min(d.5) as isize;
                unsafe {
                    (gl_ref.bind_buffer)(GL_COPY_READ_BUFFER, s.1);
                    (gl_ref.bind_buffer)(GL_COPY_WRITE_BUFFER, d.1);
                    (gl_ref.copy_buffer_sub_data)(
                        GL_COPY_READ_BUFFER,
                        GL_COPY_WRITE_BUFFER,
                        0,
                        0,
                        sz,
                    );
                }
            } else if s.2 != 0 && d.2 != 0 {
                unsafe {
                    (gl_ref.bind_fbo)(GL_READ_FRAMEBUFFER, gl_ref.read_fbo);
                    (gl_ref.fbo_tex_2d)(
                        GL_READ_FRAMEBUFFER,
                        GL_COLOR_ATTACHMENT0,
                        GL_TEXTURE_2D,
                        s.2,
                        0,
                    );
                    (gl_ref.bind_fbo)(GL_DRAW_FRAMEBUFFER, gl_ref.work_fbo);
                    (gl_ref.fbo_tex_2d)(
                        GL_DRAW_FRAMEBUFFER,
                        GL_COLOR_ATTACHMENT0,
                        GL_TEXTURE_2D,
                        d.2,
                        0,
                    );
                    (gl_ref.disable)(GL_SCISSOR_TEST);
                    (gl_ref.blit_fbo)(
                        0,
                        0,
                        s.3 as i32,
                        s.4 as i32,
                        0,
                        0,
                        d.3 as i32,
                        d.4 as i32,
                        GL_COLOR_BUFFER_BIT,
                        GL_NEAREST as u32,
                    );
                }
            }
        }
    });
}

/* ---------------- Views (RTV, DSV, SRV, UAV) ---------------- */

unsafe fn parse_view_desc(p: *const u8) -> Option<D3d11View> {
    if p.is_null() {
        return None;
    }
    unsafe {
        let h_res = *(p as *const *const c_void);
        let format = *(p.add(8) as *const u32);
        let mip_slice = *(p.add(16) as *const u32);
        Some(D3d11View {
            res_id: read_drv_id(h_res),
            format,
            mip_slice,
        })
    }
}

unsafe extern "win64" fn ddi_create_rtv(
    hdev: *mut c_void,
    p_desc: *const u8,
    hrtv: *mut c_void,
    _hrt: *mut c_void,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let id = alloc_id();
    unsafe { write_drv_id(hrtv, id) };
    if let Some(view) = unsafe { parse_view_desc(p_desc) } {
        with_umd11(|st| {
            if let Some(dev) = st.devices.get_mut(&dev_id) {
                dev.rtvs.insert(id, view);
            }
        });
    }
}

unsafe extern "win64" fn ddi_destroy_rtv(hdev: *mut c_void, hrtv: *mut c_void) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let id = unsafe { read_drv_id(hrtv) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            dev.rtvs.remove(&id);
        }
    });
}

unsafe extern "win64" fn ddi_create_dsv(
    hdev: *mut c_void,
    p_desc: *const u8,
    hdsv: *mut c_void,
    _hrt: *mut c_void,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let id = alloc_id();
    unsafe { write_drv_id(hdsv, id) };
    if let Some(view) = unsafe { parse_view_desc(p_desc) } {
        with_umd11(|st| {
            if let Some(dev) = st.devices.get_mut(&dev_id) {
                dev.dsvs.insert(id, view);
            }
        });
    }
}

unsafe extern "win64" fn ddi_destroy_dsv(hdev: *mut c_void, hdsv: *mut c_void) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let id = unsafe { read_drv_id(hdsv) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            dev.dsvs.remove(&id);
        }
    });
}

unsafe extern "win64" fn ddi_create_srv(
    hdev: *mut c_void,
    p_desc: *const u8,
    hsrv: *mut c_void,
    _hrt: *mut c_void,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let id = alloc_id();
    unsafe { write_drv_id(hsrv, id) };
    if let Some(view) = unsafe { parse_view_desc(p_desc) } {
        with_umd11(|st| {
            if let Some(dev) = st.devices.get_mut(&dev_id) {
                dev.srvs.insert(id, view);
            }
        });
    }
}

unsafe extern "win64" fn ddi_destroy_srv(hdev: *mut c_void, hsrv: *mut c_void) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let id = unsafe { read_drv_id(hsrv) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            dev.srvs.remove(&id);
        }
    });
}

unsafe extern "win64" fn ddi_create_uav(
    hdev: *mut c_void,
    p_desc: *const u8,
    huav: *mut c_void,
    _hrt: *mut c_void,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let id = alloc_id();
    unsafe { write_drv_id(huav, id) };
    if let Some(view) = unsafe { parse_view_desc(p_desc) } {
        with_umd11(|st| {
            if let Some(dev) = st.devices.get_mut(&dev_id) {
                dev.uavs.insert(id, view);
            }
        });
    }
}

unsafe extern "win64" fn ddi_destroy_uav(hdev: *mut c_void, huav: *mut c_void) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let id = unsafe { read_drv_id(huav) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            dev.uavs.remove(&id);
        }
    });
}

/* ---------------- Pipeline States & Shaders ---------------- */

unsafe extern "win64" fn ddi_create_element_layout(
    hdev: *mut c_void,
    p_create: *const u8,
    hlayout: *mut c_void,
    _hrt: *mut c_void,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let id = alloc_id();
    unsafe { write_drv_id(hlayout, id) };
    if p_create.is_null() {
        return;
    }
    let mut elems = Vec::new();
    unsafe {
        let p_elems = *(p_create as *const *const u32);
        let count = (*(p_create.add(8) as *const u32) as usize).min(32);
        if !p_elems.is_null() {
            for i in 0..count {
                let e = p_elems.add(i * 6);
                elems.push(InputElement {
                    slot: *e,
                    offset: *e.add(1),
                    format: *e.add(2),
                    per_instance: *e.add(3) != 0,
                    step_rate: *e.add(4),
                    register: *e.add(5),
                });
            }
        }
    }
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            dev.layouts.insert(id, elems);
        }
    });
}

unsafe extern "win64" fn ddi_destroy_element_layout(hdev: *mut c_void, hlayout: *mut c_void) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let id = unsafe { read_drv_id(hlayout) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            dev.layouts.remove(&id);
        }
    });
}

unsafe extern "win64" fn ddi_create_blend_state(
    hdev: *mut c_void,
    p_desc: *const u8,
    hstate: *mut c_void,
    _hrt: *mut c_void,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let id = alloc_id();
    unsafe { write_drv_id(hstate, id) };
    let desc = if !p_desc.is_null() {
        unsafe {
            // D3D10_1_DDI_BLEND_DESC: RenderTarget[0] starts at +8
            let rt0 = p_desc.add(8);
            BlendStateDesc {
                enable: *(rt0 as *const u32) != 0,
                src_color: *(rt0.add(4) as *const u32),
                dst_color: *(rt0.add(8) as *const u32),
                op_color: *(rt0.add(12) as *const u32),
                src_alpha: *(rt0.add(16) as *const u32),
                dst_alpha: *(rt0.add(20) as *const u32),
                op_alpha: *(rt0.add(24) as *const u32),
                write_mask: *rt0.add(28),
            }
        }
    } else {
        BlendStateDesc::default()
    };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            dev.blends.insert(id, desc);
        }
    });
}

unsafe extern "win64" fn ddi_destroy_blend_state(hdev: *mut c_void, hstate: *mut c_void) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let id = unsafe { read_drv_id(hstate) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            dev.blends.remove(&id);
        }
    });
}

unsafe extern "win64" fn ddi_create_ds_state(
    hdev: *mut c_void,
    p_desc: *const u32,
    hstate: *mut c_void,
    _hrt: *mut c_void,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let id = alloc_id();
    unsafe { write_drv_id(hstate, id) };
    let desc = if !p_desc.is_null() {
        unsafe {
            DepthStencilStateDesc {
                depth_enable: *p_desc != 0,
                depth_write: *p_desc.add(1) != 0,
                depth_func: *p_desc.add(2),
                stencil_enable: *p_desc.add(3) != 0,
            }
        }
    } else {
        DepthStencilStateDesc::default()
    };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            dev.ds_states.insert(id, desc);
        }
    });
}

unsafe extern "win64" fn ddi_destroy_ds_state(hdev: *mut c_void, hstate: *mut c_void) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let id = unsafe { read_drv_id(hstate) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            dev.ds_states.remove(&id);
        }
    });
}

unsafe extern "win64" fn ddi_create_rast_state(
    hdev: *mut c_void,
    p_desc: *const u32,
    hstate: *mut c_void,
    _hrt: *mut c_void,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let id = alloc_id();
    unsafe { write_drv_id(hstate, id) };
    let desc = if !p_desc.is_null() {
        unsafe {
            RasterizerStateDesc {
                fill_mode: *p_desc,
                cull_mode: *p_desc.add(1),
                front_ccw: *p_desc.add(2) != 0,
                scissor_enable: *p_desc.add(7) != 0,
            }
        }
    } else {
        RasterizerStateDesc::default()
    };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            dev.rast_states.insert(id, desc);
        }
    });
}

unsafe extern "win64" fn ddi_destroy_rast_state(hdev: *mut c_void, hstate: *mut c_void) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let id = unsafe { read_drv_id(hstate) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            dev.rast_states.remove(&id);
        }
    });
}

unsafe extern "win64" fn ddi_create_sampler(
    hdev: *mut c_void,
    p_desc: *const u32,
    hsamp: *mut c_void,
    _hrt: *mut c_void,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let id = alloc_id();
    unsafe { write_drv_id(hsamp, id) };
    let (filter, addr_u, addr_v, addr_w, border) = if !p_desc.is_null() {
        unsafe {
            let b = p_desc.add(7) as *const f32;
            (
                *p_desc,
                *p_desc.add(1),
                *p_desc.add(2),
                *p_desc.add(3),
                [*b, *b.add(1), *b.add(2), *b.add(3)],
            )
        }
    } else {
        (0x15, 3, 3, 3, [0.0; 4])
    };
    with_umd11(|st| {
        let mut gl_samp = 0u32;
        if let Some(gl) = ensure_gl(st) {
            unsafe {
                (gl.gen_samplers)(1, &mut gl_samp);
                let linear = (filter & 0x15) != 0;
                (gl.sampler_param_i)(
                    gl_samp,
                    GL_TEXTURE_MIN_FILTER,
                    if linear { GL_LINEAR } else { GL_NEAREST },
                );
                (gl.sampler_param_i)(
                    gl_samp,
                    GL_TEXTURE_MAG_FILTER,
                    if linear { GL_LINEAR } else { GL_NEAREST },
                );
                (gl.sampler_param_i)(gl_samp, GL_TEXTURE_WRAP_S, d3d11_addr_to_gl(addr_u));
                (gl.sampler_param_i)(gl_samp, GL_TEXTURE_WRAP_T, d3d11_addr_to_gl(addr_v));
                (gl.sampler_param_i)(gl_samp, GL_TEXTURE_WRAP_R, d3d11_addr_to_gl(addr_w));
                (gl.sampler_param_fv)(gl_samp, GL_TEXTURE_BORDER_COLOR, border.as_ptr());
            }
        }
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            dev.samplers.insert(id, gl_samp);
        }
    });
}

unsafe extern "win64" fn ddi_destroy_sampler(hdev: *mut c_void, hsamp: *mut c_void) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let id = unsafe { read_drv_id(hsamp) };
    with_umd11(|st| {
        let gl_s = st
            .devices
            .get_mut(&dev_id)
            .and_then(|d| d.samplers.remove(&id))
            .unwrap_or(0);
        if gl_s != 0
            && let Some(gl) = ensure_gl(st)
        {
            unsafe { (gl.delete_samplers)(1, &gl_s) };
        }
    });
}

unsafe fn parse_ddi_stage_signatures(
    p_sigs: *const u8,
) -> (Vec<SignatureElement>, Vec<SignatureElement>) {
    if p_sigs.is_null() {
        return (Vec::new(), Vec::new());
    }
    let read_entries = |ptr_arr: *const u8, count: u32| -> Vec<SignatureElement> {
        let mut out = Vec::new();
        if ptr_arr.is_null() {
            return out;
        }
        for i in 0..(count as usize).min(64) {
            let e = unsafe { ptr_arr.add(i * 12) };
            let sv = unsafe { *(e as *const u32) };
            let reg = unsafe { *(e.add(4) as *const u32) };
            let mask = unsafe { *e.add(8) } & 0xF;
            out.push(SignatureElement {
                stream: 0,
                semantic_name: String::new(),
                semantic_index: 0,
                system_value: sv,
                component_type: ComponentType::Float32,
                register: reg,
                mask,
                rw_mask: mask,
            });
        }
        out
    };
    unsafe {
        let in_ptr = *(p_sigs as *const *const u8);
        let in_cnt = *(p_sigs.add(8) as *const u32);
        let out_ptr = *(p_sigs.add(16) as *const *const u8);
        let out_cnt = *(p_sigs.add(24) as *const u32);
        (read_entries(in_ptr, in_cnt), read_entries(out_ptr, out_cnt))
    }
}

unsafe fn compile_ddi_shader(
    hdev: *mut c_void,
    p_code: *const u32,
    hshader: *mut c_void,
    p_sigs: *const u8,
) {
    let dev_id = unsafe { read_drv_id(hdev) };
    let id = alloc_id();
    unsafe { write_drv_id(hshader, id) };
    if p_code.is_null() {
        return;
    }
    let compiled = unsafe {
        let first = *p_code;
        if first == u32::from_le_bytes(*b"DXBC") {
            let total_bytes = *p_code.add(6) as usize;
            let slice =
                core::slice::from_raw_parts(p_code as *const u8, total_bytes.min(16 * 1024 * 1024));
            compile_dxbc_to_glsl(slice)
        } else {
            let len_dwords = (*p_code.add(1) as usize).clamp(2, 1_048_576);
            let toks = core::slice::from_raw_parts(p_code, len_dwords);
            let (inputs, outputs) = parse_ddi_stage_signatures(p_sigs);
            compile_shex_tokens_to_glsl(toks, inputs, outputs, None)
        }
    };
    match compiled {
        Ok(c) => {
            with_umd11(|st| {
                let compute_prog = if c.stage == ShaderStage::Compute {
                    ensure_gl(st)
                        .and_then(|gl| gl.link_compute_program(&c.glsl).ok())
                        .unwrap_or(0)
                } else {
                    0
                };
                if let Some(dev) = st.devices.get_mut(&dev_id) {
                    dev.shaders.insert(
                        id,
                        D3d11Shader {
                            compiled: c,
                            compute_prog,
                        },
                    );
                }
            });
        }
        Err(e) => {
            eprintln!("[glassbone-d3d11] DXBC compile failed: {e}");
        }
    }
}

unsafe extern "win64" fn ddi_create_vertex_shader(
    hdev: *mut c_void,
    p_code: *const u32,
    hshader: *mut c_void,
    _hrt: *mut c_void,
    p_sigs: *const u8,
) {
    let _g = SudGuard::enter();
    unsafe { compile_ddi_shader(hdev, p_code, hshader, p_sigs) };
}

unsafe extern "win64" fn ddi_create_pixel_shader(
    hdev: *mut c_void,
    p_code: *const u32,
    hshader: *mut c_void,
    _hrt: *mut c_void,
    p_sigs: *const u8,
) {
    let _g = SudGuard::enter();
    unsafe { compile_ddi_shader(hdev, p_code, hshader, p_sigs) };
}

unsafe extern "win64" fn ddi_create_compute_shader(
    hdev: *mut c_void,
    p_code: *const u32,
    hshader: *mut c_void,
    _hrt: *mut c_void,
) {
    let _g = SudGuard::enter();
    unsafe { compile_ddi_shader(hdev, p_code, hshader, ptr::null()) };
}

unsafe extern "win64" fn ddi_destroy_shader(hdev: *mut c_void, hshader: *mut c_void) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let id = unsafe { read_drv_id(hshader) };
    with_umd11(|st| {
        let mut to_del = Vec::new();
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            if let Some(sh) = dev.shaders.remove(&id)
                && sh.compute_prog != 0
            {
                to_del.push(sh.compute_prog);
            }
            dev.programs.retain(|&(v, p), prog| {
                if v == id || p == id {
                    if let Some(pr) = *prog {
                        to_del.push(pr);
                    }
                    false
                } else {
                    true
                }
            });
        }
        if !to_del.is_empty()
            && let Some(gl) = ensure_gl(st)
        {
            for pr in to_del {
                unsafe { (gl.delete_program)(pr) };
            }
        }
    });
}

/* ---------------- Context State Binding & Draw / Dispatch ---------------- */

unsafe extern "win64" fn ddi_ia_set_input_layout(hdev: *mut c_void, hlayout: *mut c_void) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let id = unsafe { read_drv_id(hlayout) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            dev.ia_layout = id;
        }
    });
}

unsafe extern "win64" fn ddi_ia_set_topology(hdev: *mut c_void, topo: u32) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            dev.ia_topology = topo;
        }
    });
}

unsafe extern "win64" fn ddi_ia_set_vertex_buffers(
    hdev: *mut c_void,
    start_slot: u32,
    num_buffers: u32,
    ph_buffers: *const *const c_void,
    p_strides: *const u32,
    p_offsets: *const u32,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            for i in 0..(num_buffers as usize) {
                let slot = start_slot as usize + i;
                if slot >= 16 {
                    break;
                }
                let bid = if ph_buffers.is_null() {
                    0
                } else {
                    unsafe { read_drv_id(*ph_buffers.add(i)) }
                };
                let stride = if p_strides.is_null() {
                    0
                } else {
                    unsafe { *p_strides.add(i) }
                };
                let offset = if p_offsets.is_null() {
                    0
                } else {
                    unsafe { *p_offsets.add(i) }
                };
                dev.ia_vbs[slot] = (bid, stride, offset);
            }
        }
    });
}

unsafe extern "win64" fn ddi_ia_set_index_buffer(
    hdev: *mut c_void,
    hbuf: *mut c_void,
    format: u32,
    offset: u32,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let bid = unsafe { read_drv_id(hbuf) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            dev.ia_ib = (bid, format, offset);
        }
    });
}

unsafe extern "win64" fn ddi_vs_set_shader(hdev: *mut c_void, hsh: *mut c_void) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let id = unsafe { read_drv_id(hsh) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            dev.vs_id = id;
        }
    });
}

unsafe extern "win64" fn ddi_ps_set_shader(hdev: *mut c_void, hsh: *mut c_void) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let id = unsafe { read_drv_id(hsh) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            dev.ps_id = id;
        }
    });
}

unsafe extern "win64" fn ddi_cs_set_shader(hdev: *mut c_void, hsh: *mut c_void) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let id = unsafe { read_drv_id(hsh) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            dev.cs_id = id;
        }
    });
}

unsafe fn set_handle_slots<const N: usize>(
    slots: &mut [u64; N],
    start: u32,
    count: u32,
    handles: *const *const c_void,
) {
    for i in 0..(count as usize) {
        let s = start as usize + i;
        if s >= N {
            break;
        }
        slots[s] = if handles.is_null() {
            0
        } else {
            unsafe { read_drv_id(*handles.add(i)) }
        };
    }
}

unsafe extern "win64" fn ddi_vs_set_cbs(
    hdev: *mut c_void,
    start: u32,
    count: u32,
    handles: *const *const c_void,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            unsafe { set_handle_slots(&mut dev.vs_cbs, start, count, handles) };
        }
    });
}

unsafe extern "win64" fn ddi_ps_set_cbs(
    hdev: *mut c_void,
    start: u32,
    count: u32,
    handles: *const *const c_void,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            unsafe { set_handle_slots(&mut dev.ps_cbs, start, count, handles) };
        }
    });
}

unsafe extern "win64" fn ddi_cs_set_cbs(
    hdev: *mut c_void,
    start: u32,
    count: u32,
    handles: *const *const c_void,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            unsafe { set_handle_slots(&mut dev.cs_cbs, start, count, handles) };
        }
    });
}

unsafe extern "win64" fn ddi_ps_set_srvs(
    hdev: *mut c_void,
    start: u32,
    count: u32,
    handles: *const *const c_void,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            unsafe { set_handle_slots(&mut dev.ps_srvs, start, count, handles) };
        }
    });
}

unsafe extern "win64" fn ddi_vs_set_srvs(
    hdev: *mut c_void,
    start: u32,
    count: u32,
    handles: *const *const c_void,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            unsafe { set_handle_slots(&mut dev.vs_srvs, start, count, handles) };
        }
    });
}

unsafe extern "win64" fn ddi_cs_set_srvs(
    hdev: *mut c_void,
    start: u32,
    count: u32,
    handles: *const *const c_void,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            unsafe { set_handle_slots(&mut dev.cs_srvs, start, count, handles) };
        }
    });
}

unsafe extern "win64" fn ddi_ps_set_samplers(
    hdev: *mut c_void,
    start: u32,
    count: u32,
    handles: *const *const c_void,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            unsafe { set_handle_slots(&mut dev.ps_samplers, start, count, handles) };
        }
    });
}

unsafe extern "win64" fn ddi_vs_set_samplers(
    hdev: *mut c_void,
    start: u32,
    count: u32,
    handles: *const *const c_void,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            unsafe { set_handle_slots(&mut dev.vs_samplers, start, count, handles) };
        }
    });
}

unsafe extern "win64" fn ddi_cs_set_samplers(
    hdev: *mut c_void,
    start: u32,
    count: u32,
    handles: *const *const c_void,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            unsafe { set_handle_slots(&mut dev.cs_samplers, start, count, handles) };
        }
    });
}

unsafe extern "win64" fn ddi_cs_set_uavs(
    hdev: *mut c_void,
    start: u32,
    count: u32,
    handles: *const *const c_void,
    _init_counts: *const u32,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            unsafe { set_handle_slots(&mut dev.cs_uavs, start, count, handles) };
        }
    });
}

unsafe extern "win64" fn ddi_set_blend_state(
    hdev: *mut c_void,
    hstate: *mut c_void,
    factor: *const f32,
    _sample_mask: u32,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let id = unsafe { read_drv_id(hstate) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            dev.blend_id = id;
            if !factor.is_null() {
                unsafe {
                    dev.blend_factor = [*factor, *factor.add(1), *factor.add(2), *factor.add(3)];
                }
            }
        }
    });
}

unsafe extern "win64" fn ddi_set_ds_state(
    hdev: *mut c_void,
    hstate: *mut c_void,
    _stencil_ref: u32,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let id = unsafe { read_drv_id(hstate) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            dev.ds_id = id;
        }
    });
}

unsafe extern "win64" fn ddi_set_rast_state(hdev: *mut c_void, hstate: *mut c_void) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let id = unsafe { read_drv_id(hstate) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            dev.rast_id = id;
        }
    });
}

unsafe extern "win64" fn ddi_set_render_targets(
    hdev: *mut c_void,
    ph_rtvs: *const *const c_void,
    num_rtvs: u32,
    _clear_slots: u32,
    h_dsv: *mut c_void,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let dsv_id = unsafe { read_drv_id(h_dsv) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            let n = (num_rtvs as usize).min(8);
            dev.num_rtvs = n;
            dev.rtv_slots = [0; 8];
            if !ph_rtvs.is_null() {
                for (i, slot) in dev.rtv_slots.iter_mut().enumerate().take(n) {
                    *slot = unsafe { read_drv_id(*ph_rtvs.add(i)) };
                }
            }
            dev.dsv_slot = dsv_id;
        }
    });
}

unsafe extern "win64" fn ddi_set_viewports(
    hdev: *mut c_void,
    num_vps: u32,
    _clear_vps: u32,
    p_vps: *const f32,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            let n = (num_vps as usize).min(8);
            dev.num_viewports = n;
            if !p_vps.is_null() {
                for (i, slot) in dev.viewports.iter_mut().enumerate().take(n) {
                    unsafe {
                        let vp = p_vps.add(i * 6);
                        *slot = (*vp, *vp.add(1), *vp.add(2), *vp.add(3));
                    }
                }
            }
        }
    });
}

unsafe extern "win64" fn ddi_set_scissor_rects(
    hdev: *mut c_void,
    num_rects: u32,
    _clear_rects: u32,
    p_rects: *const i32,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            let n = (num_rects as usize).min(8);
            dev.num_scissors = n;
            if !p_rects.is_null() {
                for (i, slot) in dev.scissors.iter_mut().enumerate().take(n) {
                    unsafe {
                        let r = p_rects.add(i * 4);
                        *slot = (*r, *r.add(1), *r.add(2), *r.add(3));
                    }
                }
            }
        }
    });
}

unsafe extern "win64" fn ddi_clear_rtv(
    hdev: *mut c_void,
    hrtv: *mut c_void,
    color_rgba: *const f32,
) {
    let _g = SudGuard::enter();
    if color_rgba.is_null() {
        return;
    }
    let dev_id = unsafe { read_drv_id(hdev) };
    let rtv_id = unsafe { read_drv_id(hrtv) };
    let rgba = unsafe {
        [
            *color_rgba,
            *color_rgba.add(1),
            *color_rgba.add(2),
            *color_rgba.add(3),
        ]
    };
    with_umd11(|st| {
        let Some(gl) = ensure_gl(st) else {
            return;
        };
        let gl_ptr = gl as *const Gl11Backend;
        let gl_ref = unsafe { &*gl_ptr };
        let Some(dev) = st.devices.get_mut(&dev_id) else {
            return;
        };
        dev.clear_calls += 1;
        if let Some(view) = dev.rtvs.get(&rtv_id).copied()
            && let Some(res) = dev.resources.get_mut(&view.res_id)
        {
            sync_resource_to_gl(gl_ref, res);
            let att = GL_COLOR_ATTACHMENT0;
            unsafe {
                (gl_ref.bind_fbo)(GL_FRAMEBUFFER, gl_ref.work_fbo);
                (gl_ref.fbo_tex_2d)(
                    GL_FRAMEBUFFER,
                    GL_COLOR_ATTACHMENT0,
                    GL_TEXTURE_2D,
                    res.gl_tex,
                    view.mip_slice as i32,
                );
                (gl_ref.draw_buffers)(1, &att);
                (gl_ref.disable)(GL_SCISSOR_TEST);
                (gl_ref.color_mask)(1, 1, 1, 1);
                (gl_ref.clear_buffer_fv)(GL_COLOR, 0, rgba.as_ptr());
            }
        }
    });
}

unsafe extern "win64" fn ddi_clear_dsv(
    hdev: *mut c_void,
    hdsv: *mut c_void,
    flags: u32,
    depth: f32,
    stencil: u8,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let dsv_id = unsafe { read_drv_id(hdsv) };
    with_umd11(|st| {
        let Some(gl) = ensure_gl(st) else {
            return;
        };
        let gl_ptr = gl as *const Gl11Backend;
        let gl_ref = unsafe { &*gl_ptr };
        let Some(dev) = st.devices.get_mut(&dev_id) else {
            return;
        };
        if let Some(view) = dev.dsvs.get(&dsv_id).copied()
            && let Some(res) = dev.resources.get_mut(&view.res_id)
        {
            sync_resource_to_gl(gl_ref, res);
            let fi = dxgi_format_to_gl(if view.format != 0 {
                view.format
            } else {
                res.format
            });
            let att = if fi.has_stencil {
                GL_DEPTH_STENCIL_ATTACHMENT
            } else {
                GL_DEPTH_ATTACHMENT
            };
            unsafe {
                (gl_ref.bind_fbo)(GL_FRAMEBUFFER, gl_ref.work_fbo);
                (gl_ref.fbo_tex_2d)(
                    GL_FRAMEBUFFER,
                    att,
                    GL_TEXTURE_2D,
                    res.gl_tex,
                    view.mip_slice as i32,
                );
                (gl_ref.disable)(GL_SCISSOR_TEST);
                (gl_ref.depth_mask)(1);
                match flags & 3 {
                    3 if fi.has_stencil => {
                        (gl_ref.clear_buffer_fi)(GL_DEPTH_STENCIL, 0, depth, stencil as i32)
                    }
                    2 if fi.has_stencil => {
                        let s = stencil as i32;
                        (gl_ref.clear_buffer_iv)(GL_STENCIL, 0, &s);
                    }
                    _ => (gl_ref.clear_buffer_fv)(GL_DEPTH, 0, &depth),
                }
            }
        }
    });
}

unsafe extern "win64" fn ddi_draw(hdev: *mut c_void, vertex_count: u32, start_vertex: u32) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    with_umd11(|st| {
        let Some(gl) = ensure_gl(st) else {
            return;
        };
        let gl_ptr = gl as *const Gl11Backend;
        let gl_ref = unsafe { &*gl_ptr };
        let Some(dev) = st.devices.get_mut(&dev_id) else {
            return;
        };
        if prepare_draw_pipeline(gl_ref, dev).is_some() {
            let mode = d3d11_topology_to_gl(dev.ia_topology);
            unsafe { (gl_ref.draw_arrays)(mode, start_vertex as i32, vertex_count as i32) };
            dev.draw_calls += 1;
        }
    });
}

unsafe extern "win64" fn ddi_draw_instanced(
    hdev: *mut c_void,
    vertex_count: u32,
    instance_count: u32,
    start_vertex: u32,
    _start_instance: u32,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    with_umd11(|st| {
        let Some(gl) = ensure_gl(st) else {
            return;
        };
        let gl_ptr = gl as *const Gl11Backend;
        let gl_ref = unsafe { &*gl_ptr };
        let Some(dev) = st.devices.get_mut(&dev_id) else {
            return;
        };
        if prepare_draw_pipeline(gl_ref, dev).is_some() {
            let mode = d3d11_topology_to_gl(dev.ia_topology);
            unsafe {
                (gl_ref.draw_arrays_inst)(
                    mode,
                    start_vertex as i32,
                    vertex_count as i32,
                    instance_count as i32,
                );
            }
            dev.draw_calls += 1;
        }
    });
}

unsafe extern "win64" fn ddi_draw_indexed(
    hdev: *mut c_void,
    index_count: u32,
    start_index: u32,
    base_vertex: i32,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    with_umd11(|st| {
        let Some(gl) = ensure_gl(st) else {
            return;
        };
        let gl_ptr = gl as *const Gl11Backend;
        let gl_ref = unsafe { &*gl_ptr };
        let Some(dev) = st.devices.get_mut(&dev_id) else {
            return;
        };
        if prepare_draw_pipeline(gl_ref, dev).is_some() {
            let (ib_id, fmt, ib_off) = dev.ia_ib;
            if let Some(res) = dev.resources.get_mut(&ib_id) {
                sync_resource_to_gl(gl_ref, res);
                let (idx_ty, idx_sz) = if fmt == 42 {
                    (GL_UNSIGNED_INT, 4usize)
                } else {
                    (GL_UNSIGNED_SHORT, 2usize)
                };
                let byte_off = (ib_off as usize) + (start_index as usize) * idx_sz;
                let mode = d3d11_topology_to_gl(dev.ia_topology);
                unsafe {
                    (gl_ref.bind_buffer)(GL_ELEMENT_ARRAY_BUFFER, res.gl_buf);
                    (gl_ref.draw_elems_base)(
                        mode,
                        index_count as i32,
                        idx_ty,
                        byte_off as *const c_void,
                        base_vertex,
                    );
                }
                dev.draw_calls += 1;
            }
        }
    });
}

unsafe extern "win64" fn ddi_draw_indexed_instanced(
    hdev: *mut c_void,
    index_count: u32,
    instance_count: u32,
    start_index: u32,
    base_vertex: i32,
    _start_instance: u32,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    with_umd11(|st| {
        let Some(gl) = ensure_gl(st) else {
            return;
        };
        let gl_ptr = gl as *const Gl11Backend;
        let gl_ref = unsafe { &*gl_ptr };
        let Some(dev) = st.devices.get_mut(&dev_id) else {
            return;
        };
        if prepare_draw_pipeline(gl_ref, dev).is_some() {
            let (ib_id, fmt, ib_off) = dev.ia_ib;
            if let Some(res) = dev.resources.get_mut(&ib_id) {
                sync_resource_to_gl(gl_ref, res);
                let (idx_ty, idx_sz) = if fmt == 42 {
                    (GL_UNSIGNED_INT, 4usize)
                } else {
                    (GL_UNSIGNED_SHORT, 2usize)
                };
                let byte_off = (ib_off as usize) + (start_index as usize) * idx_sz;
                let mode = d3d11_topology_to_gl(dev.ia_topology);
                unsafe {
                    (gl_ref.bind_buffer)(GL_ELEMENT_ARRAY_BUFFER, res.gl_buf);
                    (gl_ref.draw_elems_inst_base)(
                        mode,
                        index_count as i32,
                        idx_ty,
                        byte_off as *const c_void,
                        instance_count as i32,
                        base_vertex,
                    );
                }
                dev.draw_calls += 1;
            }
        }
    });
}

unsafe extern "win64" fn ddi_dispatch(hdev: *mut c_void, x: u32, y: u32, z: u32) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    with_umd11(|st| {
        let Some(gl) = ensure_gl(st) else {
            return;
        };
        let gl_ptr = gl as *const Gl11Backend;
        let gl_ref = unsafe { &*gl_ptr };
        let Some(dev) = st.devices.get_mut(&dev_id) else {
            return;
        };
        let prog = dev
            .shaders
            .get(&dev.cs_id)
            .map(|s| s.compute_prog)
            .unwrap_or(0);
        if prog == 0 {
            return;
        }
        unsafe { (gl_ref.use_program)(prog) };
        for slot in 0..14usize {
            if dev.cs_cbs[slot] != 0
                && let Some(res) = dev.resources.get_mut(&dev.cs_cbs[slot])
            {
                sync_resource_to_gl(gl_ref, res);
                unsafe {
                    (gl_ref.bind_buffer_base)(
                        GL_UNIFORM_BUFFER,
                        CS_CB_BINDING_BASE + slot as u32,
                        res.gl_buf,
                    );
                }
            }
        }
        for slot in 0..16usize {
            if dev.cs_srvs[slot] != 0
                && let Some(view) = dev.srvs.get(&dev.cs_srvs[slot]).copied()
                && let Some(res) = dev.resources.get_mut(&view.res_id)
            {
                sync_resource_to_gl(gl_ref, res);
                if res.dim == 1 || res.dim == 6 {
                    unsafe {
                        (gl_ref.bind_buffer_base)(
                            GL_SHADER_STORAGE_BUFFER,
                            slot as u32 + 8,
                            res.gl_buf,
                        );
                    }
                } else {
                    let unit = CS_TEX_UNIT_BASE + slot as u32;
                    unsafe {
                        (gl_ref.active_texture)(GL_TEXTURE0 + unit);
                        (gl_ref.bind_texture)(GL_TEXTURE_2D, res.gl_tex);
                    }
                }
            }
        }
        for slot in 0..8usize {
            if dev.cs_uavs[slot] != 0
                && let Some(view) = dev.uavs.get(&dev.cs_uavs[slot]).copied()
                && let Some(res) = dev.resources.get_mut(&view.res_id)
            {
                sync_resource_to_gl(gl_ref, res);
                if res.dim == 1 || res.dim == 6 {
                    unsafe {
                        (gl_ref.bind_buffer_base)(
                            GL_SHADER_STORAGE_BUFFER,
                            slot as u32,
                            res.gl_buf,
                        );
                    }
                } else {
                    let fi = dxgi_format_to_gl(if view.format != 0 {
                        view.format
                    } else {
                        res.format
                    });
                    unsafe {
                        (gl_ref.bind_image_texture)(
                            slot as u32,
                            res.gl_tex,
                            view.mip_slice as i32,
                            0,
                            0,
                            GL_READ_WRITE,
                            fi.internal,
                        );
                    }
                }
            }
        }
        unsafe {
            (gl_ref.dispatch_compute)(x.max(1), y.max(1), z.max(1));
            (gl_ref.memory_barrier)(GL_ALL_BARRIER_BITS);
        }
    });
}

unsafe extern "win64" fn ddi_flush(_hdev: *mut c_void) {
    let _g = SudGuard::enter();
    with_umd11(|st| {
        if let Some(gl) = ensure_gl(st) {
            unsafe { (gl.flush)() };
        }
    });
}

unsafe extern "win64" fn ddi_gen_mips(hdev: *mut c_void, hsrv: *mut c_void) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let srv_id = unsafe { read_drv_id(hsrv) };
    with_umd11(|st| {
        let Some(gl) = ensure_gl(st) else {
            return;
        };
        let gl_ptr = gl as *const Gl11Backend;
        let gl_ref = unsafe { &*gl_ptr };
        if let Some(dev) = st.devices.get_mut(&dev_id)
            && let Some(view) = dev.srvs.get(&srv_id).copied()
            && let Some(res) = dev.resources.get_mut(&view.res_id)
        {
            sync_resource_to_gl(gl_ref, res);
            if res.gl_tex != 0 {
                unsafe {
                    (gl_ref.bind_texture)(GL_TEXTURE_2D, res.gl_tex);
                    (gl_ref.tex_param_i)(
                        GL_TEXTURE_2D,
                        GL_TEXTURE_MIN_FILTER,
                        GL_LINEAR_MIPMAP_LINEAR,
                    );
                    (gl_ref.gen_mipmap)(GL_TEXTURE_2D);
                }
            }
        }
    });
}

unsafe extern "win64" fn ddi_check_format_support(
    _hdev: *mut c_void,
    format: u32,
    p_caps: *mut u32,
) {
    let _g = SudGuard::enter();
    if p_caps.is_null() {
        return;
    }
    // D3D10_DDI_FORMAT_SUPPORT_* bitmask:
    // SHADER_SAMPLE(0x01) | RENDERTARGET(0x02) | BLENDABLE(0x04) | MULTISAMPLE_RENDERTARGET(0x08) |
    // MULTISAMPLE_LOAD(0x10) | NOT_SUPPORTED(0x80000000)
    let caps = match format {
        // Common color / buffer / depth formats supported on Mesa GL 4.3
        1..=65 | 87..=91 => 0x0000_0007u32,
        _ => 0x0000_0001u32,
    };
    unsafe { *p_caps = caps };
}

unsafe extern "win64" fn ddi_check_msaa_quality(
    _hdev: *mut c_void,
    _format: u32,
    sample_count: u32,
    _flags: u32,
    p_levels: *mut u32,
) {
    let _g = SudGuard::enter();
    if !p_levels.is_null() {
        unsafe { *p_levels = if sample_count <= 1 { 1 } else { 0 } };
    }
}

unsafe extern "win64" fn ddi_check_counter_info(_hdev: *mut c_void, p_info: *mut u8) {
    let _g = SudGuard::enter();
    if !p_info.is_null() {
        unsafe { ptr::write_bytes(p_info, 0, 12) };
    }
}

unsafe extern "win64" fn ddi_destroy_device(hdev: *mut c_void) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    with_umd11(|st| {
        st.devices.remove(&dev_id);
    });
}

/* ---------------- DXGI DDI Base Functions ---------------- */

unsafe extern "win64" fn dxgi_ddi_present(p_present: *const u8) -> i32 {
    let _g = SudGuard::enter();
    if p_present.is_null() {
        return E_INVALIDARG;
    }
    let dev_id = unsafe { read_drv_id(*(p_present as *const *const c_void)) };
    let surf_id = unsafe { read_drv_id(*(p_present.add(8) as *const *const c_void)) };
    with_umd11(|st| {
        let Some(gl) = ensure_gl(st) else {
            return;
        };
        let gl_ptr = gl as *const Gl11Backend;
        let gl_ref = unsafe { &*gl_ptr };
        let Some(dev) = st.devices.get_mut(&dev_id) else {
            return;
        };
        let mut present_tex = 0u32;
        let mut w = 0u32;
        let mut h = 0u32;
        if let Some(res) = dev.resources.get_mut(&surf_id) {
            sync_resource_to_gl(gl_ref, res);
            present_tex = res.gl_tex;
            w = res.width;
            h = res.height;
        }
        if present_tex != 0 && w > 0 && h > 0 {
            let npix = (w as usize) * (h as usize);
            dev.readback_buf.resize(npix, 0);
            dev.flip_buf.resize(npix, 0);
            unsafe {
                (gl_ref.bind_fbo)(GL_READ_FRAMEBUFFER, gl_ref.read_fbo);
                (gl_ref.fbo_tex_2d)(
                    GL_READ_FRAMEBUFFER,
                    GL_COLOR_ATTACHMENT0,
                    GL_TEXTURE_2D,
                    present_tex,
                    0,
                );
                (gl_ref.pixel_store_i)(GL_PACK_ALIGNMENT, 4);
                (gl_ref.read_pixels)(
                    0,
                    0,
                    w as i32,
                    h as i32,
                    GL_BGRA,
                    GL_UNSIGNED_BYTE,
                    dev.readback_buf.as_mut_ptr() as *mut c_void,
                );
            }
            let row = w as usize;
            for y in 0..(h as usize) {
                let src_row = &dev.readback_buf[(h as usize - 1 - y) * row..(h as usize - y) * row];
                let dst_row = &mut dev.flip_buf[y * row..(y + 1) * row];
                for (d, &s) in dst_row.iter_mut().zip(src_row.iter()) {
                    *d = s | 0xFF00_0000;
                }
            }
            let hwnd = get_primary_hwnd();
            if hwnd != 0 {
                present_hwnd_pixels(hwnd, w, h, &dev.flip_buf);
            }
            dev.present_frames += 1;
            if dev.present_frames <= 3 || dev.present_frames.is_multiple_of(120) {
                eprintln!(
                    "[glassbone-d3d11] Present frame #{} ({}x{}, draws={}, clears={}, hwnd=0x{:x})",
                    dev.present_frames, w, h, dev.draw_calls, dev.clear_calls, hwnd
                );
            }
        }
    });
    S_OK
}

unsafe extern "win64" fn dxgi_ddi_get_gamma_caps(p_args: *mut u8) -> i32 {
    let _g = SudGuard::enter();
    if !p_args.is_null() {
        let p_caps = unsafe { *(p_args.add(8) as *const *mut u8) };
        if !p_caps.is_null() {
            unsafe { ptr::write_bytes(p_caps, 0, 1044) };
        }
    }
    S_OK
}

unsafe extern "win64" fn dxgi_ddi_set_display_mode(_p_args: *const u8) -> i32 {
    let _g = SudGuard::enter();
    S_OK
}

unsafe extern "win64" fn dxgi_ddi_set_resource_priority(_p_args: *const u8) -> i32 {
    let _g = SudGuard::enter();
    S_OK
}

unsafe extern "win64" fn dxgi_ddi_query_resource_residency(p_args: *const u8) -> i32 {
    let _g = SudGuard::enter();
    if !p_args.is_null() {
        unsafe {
            let p_status = *(p_args.add(16) as *const *mut u32);
            let count = *(p_args.add(24) as *const usize);
            if !p_status.is_null() {
                for i in 0..count.min(256) {
                    *p_status.add(i) = 1; // DXGI_DDI_RESIDENCY_FULLY_RESIDENT
                }
            }
        }
    }
    S_OK
}

unsafe extern "win64" fn dxgi_ddi_rotate_resource_identities(p_args: *const u8) -> i32 {
    let _g = SudGuard::enter();
    if p_args.is_null() {
        return E_INVALIDARG;
    }
    let dev_id = unsafe { read_drv_id(*(p_args as *const *const c_void)) };
    let p_res = unsafe { *(p_args.add(8) as *const *const *mut c_void) };
    let count = unsafe { *(p_args.add(16) as *const u32) as usize };
    if p_res.is_null() || count < 2 {
        return S_OK;
    }
    let mut ids = Vec::with_capacity(count);
    for i in 0..count.min(16) {
        ids.push(unsafe { read_drv_id(*p_res.add(i)) });
    }
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            let mut textures = Vec::with_capacity(ids.len());
            for &id in &ids {
                textures.push(dev.resources.get(&id).map(|r| r.gl_tex).unwrap_or(0));
            }
            for (i, &id) in ids.iter().enumerate() {
                let next_tex = textures[(i + 1) % textures.len()];
                if let Some(res) = dev.resources.get_mut(&id) {
                    res.gl_tex = next_tex;
                }
            }
        }
    });
    S_OK
}

unsafe extern "win64" fn dxgi_ddi_blt(p_args: *const u8) -> i32 {
    let _g = SudGuard::enter();
    if p_args.is_null() {
        return E_INVALIDARG;
    }
    unsafe {
        let hdev = *(p_args as *const *mut c_void);
        let h_dst = *(p_args.add(8) as *const *mut c_void);
        let h_src = *(p_args.add(32) as *const *mut c_void);
        ddi_resource_copy(hdev, h_dst, h_src);
    }
    S_OK
}

unsafe extern "win64" fn dxgi_ddi_resolve_shared_resource(_p_args: *const u8) -> i32 {
    let _g = SudGuard::enter();
    S_OK
}

/* ---------------- Adapter Functions & OpenAdapter10_2 ---------------- */

fn fill_d3d11_device_funcs(dst: *mut usize, iface: u32) {
    if dst.is_null() {
        return;
    }
    let major = iface >> 16;
    let minor = iface & 0xFFFF;
    let count = if major >= 11 {
        146usize
    } else if minor >= 1 {
        103usize
    } else {
        101usize
    };
    let noop = ddi_noop as *const () as usize;
    unsafe {
        for i in 0..count {
            *dst.add(i) = noop;
        }
        let set = |idx: usize, f: usize| {
            if idx < count {
                *dst.add(idx) = f;
            }
        };
        set(0, ddi_resource_update_subresource_up as *const () as usize);
        set(1, ddi_vs_set_cbs as *const () as usize);
        set(2, ddi_ps_set_srvs as *const () as usize);
        set(3, ddi_ps_set_shader as *const () as usize);
        set(4, ddi_ps_set_samplers as *const () as usize);
        set(5, ddi_vs_set_shader as *const () as usize);
        set(6, ddi_draw_indexed as *const () as usize);
        set(7, ddi_draw as *const () as usize);
        set(8, ddi_resource_map as *const () as usize);
        set(9, ddi_resource_unmap as *const () as usize);
        set(10, ddi_resource_map as *const () as usize);
        set(11, ddi_resource_map as *const () as usize);
        set(12, ddi_resource_unmap as *const () as usize);
        set(13, ddi_ps_set_cbs as *const () as usize);
        set(14, ddi_ia_set_input_layout as *const () as usize);
        set(15, ddi_ia_set_vertex_buffers as *const () as usize);
        set(16, ddi_ia_set_index_buffer as *const () as usize);
        set(17, ddi_draw_indexed_instanced as *const () as usize);
        set(18, ddi_draw_instanced as *const () as usize);
        set(19, ddi_resource_map as *const () as usize);
        set(20, ddi_resource_unmap as *const () as usize);
        set(23, ddi_ia_set_topology as *const () as usize);
        set(24, ddi_resource_map as *const () as usize);
        set(25, ddi_resource_unmap as *const () as usize);
        set(26, ddi_vs_set_srvs as *const () as usize);
        set(27, ddi_vs_set_samplers as *const () as usize);
        set(30, ddi_set_render_targets as *const () as usize);
        set(33, ddi_set_blend_state as *const () as usize);
        set(34, ddi_set_ds_state as *const () as usize);
        set(35, ddi_set_rast_state as *const () as usize);
        set(39, ddi_resource_update_subresource_up as *const () as usize);
        set(42, ddi_set_viewports as *const () as usize);
        set(43, ddi_set_scissor_rects as *const () as usize);
        set(44, ddi_clear_rtv as *const () as usize);
        set(45, ddi_clear_dsv as *const () as usize);
        set(48, ddi_flush as *const () as usize);
        set(49, ddi_gen_mips as *const () as usize);
        set(50, ddi_resource_copy as *const () as usize);
        set(52, ddi_resource_map as *const () as usize);
        set(53, ddi_resource_unmap as *const () as usize);
        set(54, ddi_resource_is_staging_busy as *const () as usize);
        set(56, ddi_calc_private_8 as *const () as usize);
        set(57, ddi_calc_private_8 as *const () as usize);
        set(58, ddi_create_resource as *const () as usize);
        set(60, ddi_destroy_resource as *const () as usize);
        set(61, ddi_calc_private_8 as *const () as usize);
        set(62, ddi_create_srv as *const () as usize);
        set(63, ddi_destroy_srv as *const () as usize);
        set(64, ddi_calc_private_8 as *const () as usize);
        set(65, ddi_create_rtv as *const () as usize);
        set(66, ddi_destroy_rtv as *const () as usize);
        set(67, ddi_calc_private_8 as *const () as usize);
        set(68, ddi_create_dsv as *const () as usize);
        set(69, ddi_destroy_dsv as *const () as usize);
        set(70, ddi_calc_private_8 as *const () as usize);
        set(71, ddi_create_element_layout as *const () as usize);
        set(72, ddi_destroy_element_layout as *const () as usize);
        set(73, ddi_calc_private_8 as *const () as usize);
        set(74, ddi_create_blend_state as *const () as usize);
        set(75, ddi_destroy_blend_state as *const () as usize);
        set(76, ddi_calc_private_8 as *const () as usize);
        set(77, ddi_create_ds_state as *const () as usize);
        set(78, ddi_destroy_ds_state as *const () as usize);
        set(79, ddi_calc_private_8 as *const () as usize);
        set(80, ddi_create_rast_state as *const () as usize);
        set(81, ddi_destroy_rast_state as *const () as usize);
        set(82, ddi_calc_private_shader as *const () as usize);
        set(83, ddi_create_vertex_shader as *const () as usize);
        set(85, ddi_create_pixel_shader as *const () as usize);
        set(86, ddi_calc_private_gs_so as *const () as usize);
        set(88, ddi_destroy_shader as *const () as usize);
        set(89, ddi_calc_private_8 as *const () as usize);
        set(90, ddi_create_sampler as *const () as usize);
        set(91, ddi_destroy_sampler as *const () as usize);
        set(92, ddi_calc_private_8 as *const () as usize);
        set(95, ddi_check_format_support as *const () as usize);
        set(96, ddi_check_msaa_quality as *const () as usize);
        set(97, ddi_check_counter_info as *const () as usize);
        set(99, ddi_destroy_device as *const () as usize);
        set(101, ddi_resource_copy as *const () as usize);
        set(116, ddi_check_deferred_handle_sizes as *const () as usize);
        set(117, ddi_calc_deferred_handle_size as *const () as usize);
        set(118, ddi_calc_private_deferred_ctx as *const () as usize);
        set(121, ddi_calc_private_8 as *const () as usize);
        set(124, ddi_calc_private_shader as *const () as usize);
        set(131, ddi_create_compute_shader as *const () as usize);
        set(132, ddi_cs_set_shader as *const () as usize);
        set(133, ddi_cs_set_srvs as *const () as usize);
        set(134, ddi_cs_set_samplers as *const () as usize);
        set(135, ddi_cs_set_cbs as *const () as usize);
        set(136, ddi_calc_private_8 as *const () as usize);
        set(137, ddi_create_uav as *const () as usize);
        set(138, ddi_destroy_uav as *const () as usize);
        set(141, ddi_cs_set_uavs as *const () as usize);
        set(142, ddi_dispatch as *const () as usize);
    }
}

fn fill_dxgi_base_funcs(dst: *mut usize) {
    if dst.is_null() {
        return;
    }
    unsafe {
        *dst = dxgi_ddi_present as *const () as usize;
        *dst.add(1) = dxgi_ddi_get_gamma_caps as *const () as usize;
        *dst.add(2) = dxgi_ddi_set_display_mode as *const () as usize;
        *dst.add(3) = dxgi_ddi_set_resource_priority as *const () as usize;
        *dst.add(4) = dxgi_ddi_query_resource_residency as *const () as usize;
        *dst.add(5) = dxgi_ddi_rotate_resource_identities as *const () as usize;
        *dst.add(6) = dxgi_ddi_blt as *const () as usize;
        *dst.add(7) = dxgi_ddi_resolve_shared_resource as *const () as usize;
    }
}

unsafe extern "win64" fn adapter_calc_private_device_size(
    _hadapter: usize,
    _p_data: *const u8,
) -> usize {
    let _g = SudGuard::enter();
    8
}

unsafe extern "win64" fn adapter_create_device(_hadapter: usize, p_create: *mut u8) -> i32 {
    let _g = SudGuard::enter();
    if p_create.is_null() {
        return E_INVALIDARG;
    }
    let iface = unsafe { *(p_create.add(8) as *const u32) };
    let version = unsafe { *(p_create.add(12) as *const u32) };
    let dev_funcs = unsafe { *(p_create.add(24) as *const *mut usize) };
    let h_drv_dev = unsafe { *(p_create.add(32) as *const *mut c_void) };
    let dxgi_funcs = unsafe { *(p_create.add(48) as *const *mut usize) };

    let dev_id = alloc_id();
    unsafe { write_drv_id(h_drv_dev, dev_id) };
    fill_d3d11_device_funcs(dev_funcs, iface);
    fill_dxgi_base_funcs(dxgi_funcs);

    with_umd11(|st| {
        let _ = ensure_gl(st);
        st.devices.insert(dev_id, D3d11Device::new());
    });

    eprintln!(
        "[glassbone-d3d11] CreateDevice(iface=0x{iface:08x}, ver=0x{version:08x}) -> dev_id=0x{dev_id:x}"
    );
    S_OK
}

unsafe extern "win64" fn adapter_close_adapter(_hadapter: usize) -> i32 {
    let _g = SudGuard::enter();
    S_OK
}

unsafe extern "win64" fn adapter_get_supported_versions(
    _hadapter: usize,
    pu_entries: *mut u32,
    p_versions: *mut u64,
) -> i32 {
    let _g = SudGuard::enter();
    if pu_entries.is_null() {
        return E_INVALIDARG;
    }
    let cap = unsafe { *pu_entries } as usize;
    let total = SUPPORTED_DDI_VERSIONS.len();
    unsafe { *pu_entries = total as u32 };
    if !p_versions.is_null() {
        for (i, &v) in SUPPORTED_DDI_VERSIONS.iter().take(cap).enumerate() {
            unsafe { *p_versions.add(i) = v };
        }
    }
    S_OK
}

unsafe extern "win64" fn adapter_get_caps(_hadapter: usize, p_data: *const u8) -> i32 {
    let _g = SudGuard::enter();
    if p_data.is_null() {
        return E_INVALIDARG;
    }
    let cap_type = unsafe { *(p_data as *const u32) };
    let out = unsafe { *(p_data.add(16) as *const *mut u8) };
    let sz = unsafe { *(p_data.add(24) as *const u32) as usize };
    if !out.is_null() && sz > 0 {
        unsafe { ptr::write_bytes(out, 0, sz) };
    }
    let hr = match cap_type {
        // D3D11DDICAPS_3DPIPELINESUPPORT (0x82 = 130) & legacy alias (1051):
        // Bits 0..3 = 10_0(1), 10_1(2), 11_0(4), 11_1(8); bits 4..6 = 9_1(0x10), 9_2(0x20), 9_3(0x40).
        // Both nibbles must be contiguous low bits ((x & (x+1)) == 0): 0x77 = 9_1..9_3 + 10_0..11_0.
        130 | 1051 => {
            if !out.is_null() && sz >= 4 {
                unsafe { *(out as *mut u32) = 0x0000_0077 };
            }
            S_OK
        }
        // D3D11DDICAPS_SHADER (0x81 = 129): FL 11_0 requires bit 1 (0x02 = compute/raw/structured).
        129 | 1052 => {
            if !out.is_null() && sz >= 4 {
                unsafe { *(out as *mut u32) = 0x0000_0003 };
            }
            S_OK
        }
        // D3D11DDICAPS_THREADING (128/1050) & WDDM options caps (zeroed S_OK = baseline FL 11_0).
        128 | 1050 | 1056 | 1057 => S_OK,
        _ => E_NOTIMPL,
    };
    if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        eprintln!("[glassbone-d3d11] GetCaps(type={cap_type}, sz={sz}) -> 0x{hr:08x}");
    }
    hr
}

/// Exported WDDM entry point: `glassbone_umd64.dll!OpenAdapter10_2`.
pub unsafe extern "win64" fn umd_open_adapter_10_2(p_open: *mut u8) -> i32 {
    let _g = SudGuard::enter();
    if p_open.is_null() {
        return E_INVALIDARG;
    }
    let iface = unsafe { *(p_open.add(16) as *const u32) };
    let version = unsafe { *(p_open.add(20) as *const u32) };
    let funcs = unsafe { *(p_open.add(32) as *const *mut usize) };
    unsafe {
        *(p_open.add(8) as *mut usize) = UMD11_ADAPTER_MAGIC;
        if !funcs.is_null() {
            *funcs = adapter_calc_private_device_size as *const () as usize;
            *funcs.add(1) = adapter_create_device as *const () as usize;
            *funcs.add(2) = adapter_close_adapter as *const () as usize;
            *funcs.add(3) = adapter_get_supported_versions as *const () as usize;
            *funcs.add(4) = adapter_get_caps as *const () as usize;
        }
    }
    eprintln!(
        "[glassbone-d3d11] glassbone_umd64!OpenAdapter10_2(iface=0x{iface:08x}, ver=0x{version:08x}) -> S_OK"
    );
    S_OK
}

/// Exported WDDM entry point: `glassbone_umd64.dll!OpenAdapter10`.
pub unsafe extern "win64" fn umd_open_adapter_10(p_open: *mut u8) -> i32 {
    let _g = SudGuard::enter();
    if p_open.is_null() {
        return E_INVALIDARG;
    }
    let funcs = unsafe { *(p_open.add(32) as *const *mut usize) };
    unsafe {
        *(p_open.add(8) as *mut usize) = UMD11_ADAPTER_MAGIC;
        if !funcs.is_null() {
            *funcs = adapter_calc_private_device_size as *const () as usize;
            *funcs.add(1) = adapter_create_device as *const () as usize;
            *funcs.add(2) = adapter_close_adapter as *const () as usize;
        }
    }
    eprintln!("[glassbone-d3d11] glassbone_umd64!OpenAdapter10 -> S_OK");
    S_OK
}
