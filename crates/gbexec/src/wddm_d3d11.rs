//! Clean-room pure-Rust WDDM D3D11 User-Mode Display Driver (`glassbone_umd64.dll`)
//! backing unmodified Windows 11 `d3d11.dll` and `dxgi.dll` via Linux Mesa OpenGL 4.3 / EGL.
//!
//! Exports `OpenAdapter10_2` (and `OpenAdapter10`) -> `D3D10_2DDI_ADAPTERFUNCS` ->
//! `D3D11DDI_DEVICEFUNCS` + `DXGI_DDI_BASE_FUNCTIONS`, compiling SM 4.0/5.0 bytecode to
//! GLSL 4.30 core. Presents are submitted through the Windows DXGI callbacks.
use crate::dxbc::{
    CS_CB_BINDING_BASE, CS_SRV_BUF_BINDING_BASE, CS_TEX_UNIT_BASE, CompiledDxbc, ComponentType,
    PS_CB_BINDING_BASE, PS_SRV_BUF_BINDING_BASE, PS_TEX_UNIT_BASE, ShaderStage, SignatureElement,
    VS_CB_BINDING_BASE, VS_SRV_BUF_BINDING_BASE, VS_TEX_UNIT_BASE, compile_dxbc_to_glsl,
    compile_shex_tokens_to_glsl,
};
use crate::runtime::SudGuard;
use core::cell::Cell;
use core::ffi::{c_char, c_int, c_void};
use core::ptr;
use std::collections::HashMap;
use std::ffi::CString;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

const S_OK: i32 = 0;
const E_FAIL: i32 = 0x8000_4005_u32 as i32;
const E_INVALIDARG: i32 = -2_147_024_809; // 0x80070057
const E_NOTIMPL: i32 = -2_147_467_263; // 0x80004001

// D3D10 / D3D11 WDDM DDI supported version identifiers (d3d10umddi.h):
// ((InterfaceVersion << 32) | (BuildVersion << 16))
const D3DWDDM1_3_DDI_SUPPORTED: u64 = 0x000B_0010_0001_0000;
const D3D11_1_DDI_SUPPORTED: u64 = 0x000B_000F_0000_0000;
const D3D11_0_7_DDI_SUPPORTED: u64 = 0x000B_000B_0002_0000;
const D3D11_0_DDI_SUPPORTED: u64 = 0x000B_000A_0002_0000;
const D3D10_1_DDI_SUPPORTED: u64 = 0x000A_0002_0001_0000;
const D3D10_0_DDI_SUPPORTED: u64 = 0x000A_0001_0004_0000;

const SUPPORTED_DDI_VERSIONS: &[u64] = &[
    D3DWDDM1_3_DDI_SUPPORTED,
    D3D11_1_DDI_SUPPORTED,
    D3D11_0_7_DDI_SUPPORTED,
    D3D11_0_DDI_SUPPORTED,
    D3D10_1_DDI_SUPPORTED,
    D3D10_0_DDI_SUPPORTED,
];

/* ---------------- EGL / OpenGL 4.3 Dynamic Loader ---------------- */

const RTLD_LAZY: c_int = 1;
const RTLD_GLOBAL: c_int = 0x100;

const EGL_PLATFORM_DEVICE_EXT: u32 = 0x313F;
const EGL_PLATFORM_GBM_MESA: u32 = 0x31D7;
const EGL_PLATFORM_SURFACELESS_MESA: u32 = 0x31DD;
const EGL_EXTENSIONS: i32 = 0x3055;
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
const EGL_CONTEXT_RELEASE_BEHAVIOR_KHR: i32 = 0x2097;
const EGL_CONTEXT_RELEASE_BEHAVIOR_NONE_KHR: i32 = 0x0000;
const EGL_NONE: i32 = 0x3038;

const GL_NONE: u32 = 0;
const GL_DEPTH_BUFFER_BIT: u32 = 0x0000_0100;
const GL_STENCIL_BUFFER_BIT: u32 = 0x0000_0400;
const GL_COLOR_BUFFER_BIT: u32 = 0x0000_4000;
const GL_FRAMEBUFFER_SRGB: u32 = 0x8DB9;
const GL_SAMPLE_ALPHA_TO_COVERAGE: u32 = 0x809E;
const GL_POLYGON_OFFSET_FILL: u32 = 0x8037;
const GL_DEPTH_CLAMP: u32 = 0x864F;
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
const GL_COLOR_LOGIC_OP: u32 = 0x0BF2;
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
const GL_RGB: u32 = 0x1907;
const GL_RG: u32 = 0x8227;
const GL_RGBA: u32 = 0x1908;
const GL_BGRA: u32 = 0x80E1;
const GL_RED_INTEGER: u32 = 0x8D94;
const GL_RG_INTEGER: u32 = 0x8228;
const GL_RGB_INTEGER: u32 = 0x8D98;
const GL_RGBA_INTEGER: u32 = 0x8D99;
const GL_DEPTH_COMPONENT: u32 = 0x1902;

const GL_R8: u32 = 0x8229;
const GL_R8_SNORM: u32 = 0x8F94;
const GL_R8UI: u32 = 0x8232;
const GL_R8I: u32 = 0x8231;
const GL_RG8: u32 = 0x822B;
const GL_RG8_SNORM: u32 = 0x8F95;
const GL_RG8UI: u32 = 0x8238;
const GL_RG8I: u32 = 0x8237;
const GL_RGBA8: u32 = 0x8058;
const GL_RGBA8_SNORM: u32 = 0x8F97;
const GL_RGBA8UI: u32 = 0x8D7C;
const GL_RGBA8I: u32 = 0x8D8E;
const GL_SRGB8_ALPHA8: u32 = 0x8C43;
const GL_R16: u32 = 0x822A;
const GL_R16_SNORM: u32 = 0x8F98;
const GL_R16F: u32 = 0x822D;
const GL_R16UI: u32 = 0x8234;
const GL_R16I: u32 = 0x8233;
const GL_RG16: u32 = 0x822C;
const GL_RG16_SNORM: u32 = 0x8F99;
const GL_RG16F: u32 = 0x822F;
const GL_RG16UI: u32 = 0x823A;
const GL_RG16I: u32 = 0x8239;
const GL_RGBA16: u32 = 0x805B;
const GL_RGBA16_SNORM: u32 = 0x8F9B;
const GL_RGBA16F: u32 = 0x881A;
const GL_RGBA16UI: u32 = 0x8D76;
const GL_RGBA16I: u32 = 0x8D88;
const GL_R32F: u32 = 0x822E;
const GL_R32UI: u32 = 0x8236;
const GL_R32I: u32 = 0x8235;
const GL_RG32F: u32 = 0x8230;
const GL_RG32UI: u32 = 0x823C;
const GL_RG32I: u32 = 0x823B;
const GL_RGB32F: u32 = 0x8815;
const GL_RGB32UI: u32 = 0x8D71;
const GL_RGB32I: u32 = 0x8D83;
const GL_RGBA32F: u32 = 0x8814;
const GL_RGBA32UI: u32 = 0x8D70;
const GL_RGBA32I: u32 = 0x8D82;
const GL_RGB10_A2: u32 = 0x8059;
const GL_RGB10_A2UI: u32 = 0x906F;
const GL_R11F_G11F_B10F: u32 = 0x8C3A;
const GL_DEPTH_COMPONENT16: u32 = 0x81A5;
const GL_DEPTH_COMPONENT32F: u32 = 0x8CAC;
const GL_DEPTH24_STENCIL8: u32 = 0x88F0;
const GL_DEPTH32F_STENCIL8: u32 = 0x8CAD;
const GL_UNSIGNED_INT_24_8: u32 = 0x84FA;
const GL_FLOAT_32_UNSIGNED_INT_24_8_REV: u32 = 0x8DAD;
const GL_UNSIGNED_INT_2_10_10_10_REV: u32 = 0x8368;
const GL_UNSIGNED_INT_10F_11F_11F_REV: u32 = 0x8C3B;

// Block-compressed formats (BC1..BC7)
const GL_COMPRESSED_RGBA_S3TC_DXT1_EXT: u32 = 0x83F1;
const GL_COMPRESSED_SRGB_ALPHA_S3TC_DXT1_EXT: u32 = 0x8C4D;
const GL_COMPRESSED_RGBA_S3TC_DXT3_EXT: u32 = 0x83F2;
const GL_COMPRESSED_SRGB_ALPHA_S3TC_DXT3_EXT: u32 = 0x8C4E;
const GL_COMPRESSED_RGBA_S3TC_DXT5_EXT: u32 = 0x83F3;
const GL_COMPRESSED_SRGB_ALPHA_S3TC_DXT5_EXT: u32 = 0x8C4F;
const GL_COMPRESSED_RED_RGTC1: u32 = 0x8DBB;
const GL_COMPRESSED_SIGNED_RED_RGTC1: u32 = 0x8DBC;
const GL_COMPRESSED_RG_RGTC2: u32 = 0x8DBD;
const GL_COMPRESSED_SIGNED_RG_RGTC2: u32 = 0x8DBE;
const GL_COMPRESSED_RGB_BPTC_UNSIGNED_FLOAT: u32 = 0x8E8F;
const GL_COMPRESSED_RGB_BPTC_SIGNED_FLOAT: u32 = 0x8E8E;
const GL_COMPRESSED_RGBA_BPTC_UNORM: u32 = 0x8E8C;
const GL_COMPRESSED_SRGB_ALPHA_BPTC_UNORM: u32 = 0x8E8D;

const GL_TEXTURE_1D: u32 = 0x0DE0;
const GL_TEXTURE_2D: u32 = 0x0DE1;
const GL_TEXTURE_3D: u32 = 0x806F;
const GL_TEXTURE_CUBE_MAP: u32 = 0x8513;
const GL_TEXTURE_CUBE_MAP_POSITIVE_X: u32 = 0x8515;
const GL_TEXTURE_1D_ARRAY: u32 = 0x8C18;
const GL_TEXTURE_2D_ARRAY: u32 = 0x8C1A;
const GL_TEXTURE_BUFFER: u32 = 0x8C2A;
const GL_TEXTURE_CUBE_MAP_ARRAY: u32 = 0x9009;
const GL_TEXTURE_2D_MULTISAMPLE: u32 = 0x9100;
const GL_TEXTURE_2D_MULTISAMPLE_ARRAY: u32 = 0x9102;
const GL_TEXTURE_MIN_LOD: u32 = 0x813A;
const GL_TEXTURE_MAX_LOD: u32 = 0x813B;
const GL_TEXTURE_BASE_LEVEL: u32 = 0x813C;
const GL_TEXTURE_MAX_LEVEL: u32 = 0x813D;
const GL_TEXTURE_LOD_BIAS: u32 = 0x8501;
const GL_TEXTURE_MAX_ANISOTROPY: u32 = 0x84FE;
const GL_TEXTURE_COMPARE_MODE: u32 = 0x884C;
const GL_TEXTURE_COMPARE_FUNC: u32 = 0x884D;
const GL_COMPARE_REF_TO_TEXTURE: i32 = 0x884E;
const GL_SAMPLES_PASSED: u32 = 0x8914;
const GL_TIMESTAMP: u32 = 0x8E28;
const GL_QUERY_RESULT: u32 = 0x8866;
const GL_TEXTURE0: u32 = 0x84C0;
const GL_TEXTURE_MAG_FILTER: u32 = 0x2800;
const GL_TEXTURE_MIN_FILTER: u32 = 0x2801;
const GL_TEXTURE_WRAP_S: u32 = 0x2802;
const GL_TEXTURE_WRAP_T: u32 = 0x2803;
const GL_TEXTURE_WRAP_R: u32 = 0x8072;
const GL_TEXTURE_BORDER_COLOR: u32 = 0x1004;
const GL_NEAREST: i32 = 0x2600;
const GL_LINEAR: i32 = 0x2601;
const GL_NEAREST_MIPMAP_NEAREST: i32 = 0x2700;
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
const GL_DRAW_INDIRECT_BUFFER: u32 = 0x8F3F;
const GL_DISPATCH_INDIRECT_BUFFER: u32 = 0x90EE;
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
const GL_STENCIL_ATTACHMENT: u32 = 0x8D20;
const GL_DEPTH_STENCIL_ATTACHMENT: u32 = 0x821A;
const GL_READ_WRITE: u32 = 0x88BA;
const GL_ALL_BARRIER_BITS: u32 = 0xFFFF_FFFF;

unsafe extern "C" {
    fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
    fn open(path: *const c_char, oflag: c_int, ...) -> c_int;
    fn close(fd: c_int) -> c_int;
}

type FnGbmCreateDevice = unsafe extern "C" fn(c_int) -> *mut c_void;
type FnGbmDestroyDevice = unsafe extern "C" fn(*mut c_void);

struct GbmApi {
    drm_fd: c_int,
    dev: *mut c_void,
    destroy_device: FnGbmDestroyDevice,
}
unsafe impl Send for GbmApi {}

impl Drop for GbmApi {
    fn drop(&mut self) {
        unsafe { (self.destroy_device)(self.dev) };
        if self.drm_fd >= 0 {
            unsafe { close(self.drm_fd) };
            self.drm_fd = -1;
        }
    }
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
type FnEglGetError = unsafe extern "C" fn() -> u32;
type FnEglGetProcAddress = unsafe extern "C" fn(*const c_char) -> *mut c_void;
type FnGlViewport = unsafe extern "C" fn(i32, i32, i32, i32);
type FnGlDepthRangef = unsafe extern "C" fn(f32, f32);
type FnGlScissor = unsafe extern "C" fn(i32, i32, i32, i32);
type FnGlEnable = unsafe extern "C" fn(u32);
type FnGlDisable = unsafe extern "C" fn(u32);
type FnGlEnablei = unsafe extern "C" fn(u32, u32);
type FnGlDisablei = unsafe extern "C" fn(u32, u32);
type FnGlPolygonOffset = unsafe extern "C" fn(f32, f32);
type FnGlClearBufferfv = unsafe extern "C" fn(u32, i32, *const f32);
type FnGlClearBufferfi = unsafe extern "C" fn(u32, i32, f32, i32);
type FnGlClearBufferiv = unsafe extern "C" fn(u32, i32, *const i32);
type FnGlClearBufferuiv = unsafe extern "C" fn(u32, i32, *const u32);
type FnGlReadPixels = unsafe extern "C" fn(i32, i32, i32, i32, u32, u32, *mut c_void);
type FnGlFlush = unsafe extern "C" fn();
type FnGlPixelStorei = unsafe extern "C" fn(u32, i32);
type FnGlGenTextures = unsafe extern "C" fn(i32, *mut u32);
type FnGlDeleteTextures = unsafe extern "C" fn(i32, *const u32);
type FnGlActiveTexture = unsafe extern "C" fn(u32);
type FnGlBindTexture = unsafe extern "C" fn(u32, u32);
type FnGlTexParameteri = unsafe extern "C" fn(u32, u32, i32);
type FnGlTexParameterf = unsafe extern "C" fn(u32, u32, f32);
type FnGlTexImage1D = unsafe extern "C" fn(u32, i32, i32, i32, i32, u32, u32, *const c_void);
type FnGlTexSubImage1D = unsafe extern "C" fn(u32, i32, i32, i32, u32, u32, *const c_void);
type FnGlTexImage2D = unsafe extern "C" fn(u32, i32, i32, i32, i32, i32, u32, u32, *const c_void);
type FnGlTexSubImage2D =
    unsafe extern "C" fn(u32, i32, i32, i32, i32, i32, u32, u32, *const c_void);
type FnGlTexImage3D =
    unsafe extern "C" fn(u32, i32, i32, i32, i32, i32, i32, u32, u32, *const c_void);
type FnGlTexSubImage3D =
    unsafe extern "C" fn(u32, i32, i32, i32, i32, i32, i32, i32, u32, u32, *const c_void);
type FnGlTexImage2DMultisample = unsafe extern "C" fn(u32, i32, u32, i32, i32, u8);
type FnGlTexImage3DMultisample = unsafe extern "C" fn(u32, i32, u32, i32, i32, i32, u8);
type FnGlTexBuffer = unsafe extern "C" fn(u32, u32, u32);
type FnGlTexBufferRange = unsafe extern "C" fn(u32, u32, u32, isize, isize);
type FnGlCompressedTexImage2D =
    unsafe extern "C" fn(u32, i32, u32, i32, i32, i32, i32, *const c_void);
type FnGlCompressedTexSubImage2D =
    unsafe extern "C" fn(u32, i32, i32, i32, i32, i32, u32, i32, *const c_void);
type FnGlCompressedTexImage3D =
    unsafe extern "C" fn(u32, i32, u32, i32, i32, i32, i32, i32, *const c_void);
type FnGlCompressedTexSubImage3D =
    unsafe extern "C" fn(u32, i32, i32, i32, i32, i32, i32, i32, u32, i32, *const c_void);
type FnGlCopyImageSubData =
    unsafe extern "C" fn(u32, u32, i32, i32, i32, i32, u32, u32, i32, i32, i32, i32, i32, i32, i32);
type FnGlGenerateMipmap = unsafe extern "C" fn(u32);
type FnGlGenSamplers = unsafe extern "C" fn(i32, *mut u32);
type FnGlDeleteSamplers = unsafe extern "C" fn(i32, *const u32);
type FnGlBindSampler = unsafe extern "C" fn(u32, u32);
type FnGlSamplerParameteri = unsafe extern "C" fn(u32, u32, i32);
type FnGlSamplerParameterf = unsafe extern "C" fn(u32, u32, f32);
type FnGlSamplerParameterfv = unsafe extern "C" fn(u32, u32, *const f32);
type FnGlBindImageTexture = unsafe extern "C" fn(u32, u32, i32, u8, i32, u32, u32);
type FnGlGenFramebuffers = unsafe extern "C" fn(i32, *mut u32);
type FnGlBindFramebuffer = unsafe extern "C" fn(u32, u32);
type FnGlFramebufferTexture2D = unsafe extern "C" fn(u32, u32, u32, u32, i32);
type FnGlFramebufferTextureLayer = unsafe extern "C" fn(u32, u32, u32, i32, i32);
type FnGlDrawBuffers = unsafe extern "C" fn(i32, *const u32);
type FnGlBlitFramebuffer = unsafe extern "C" fn(i32, i32, i32, i32, i32, i32, i32, i32, u32, u32);
type FnGlGenBuffers = unsafe extern "C" fn(i32, *mut u32);
type FnGlDeleteBuffers = unsafe extern "C" fn(i32, *const u32);
type FnGlBindBuffer = unsafe extern "C" fn(u32, u32);
type FnGlBindBufferBase = unsafe extern "C" fn(u32, u32, u32);
type FnGlBindBufferRange = unsafe extern "C" fn(u32, u32, u32, isize, isize);
type FnGlBufferData = unsafe extern "C" fn(u32, isize, *const c_void, u32);
type FnGlBufferSubData = unsafe extern "C" fn(u32, isize, isize, *const c_void);
type FnGlGetBufferSubData = unsafe extern "C" fn(u32, isize, isize, *mut c_void);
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
type FnGlDrawArraysInstancedBaseInstance = unsafe extern "C" fn(u32, i32, i32, i32, u32);
type FnGlDrawElementsBaseVertex = unsafe extern "C" fn(u32, i32, u32, *const c_void, i32);
type FnGlDrawElementsInstancedBaseVertex =
    unsafe extern "C" fn(u32, i32, u32, *const c_void, i32, i32);
type FnGlDrawElementsInstancedBaseVertexBaseInstance =
    unsafe extern "C" fn(u32, i32, u32, *const c_void, i32, i32, u32);
type FnGlDrawArraysIndirect = unsafe extern "C" fn(u32, *const c_void);
type FnGlDrawElementsIndirect = unsafe extern "C" fn(u32, u32, *const c_void);
type FnGlDispatchCompute = unsafe extern "C" fn(u32, u32, u32);
type FnGlDispatchComputeIndirect = unsafe extern "C" fn(isize);
type FnGlMemoryBarrier = unsafe extern "C" fn(u32);
type FnGlDepthFunc = unsafe extern "C" fn(u32);
type FnGlDepthMask = unsafe extern "C" fn(u8);
type FnGlStencilMask = unsafe extern "C" fn(u32);
type FnGlStencilFuncSeparate = unsafe extern "C" fn(u32, u32, i32, u32);
type FnGlStencilOpSeparate = unsafe extern "C" fn(u32, u32, u32, u32);
type FnGlGenQueries = unsafe extern "C" fn(i32, *mut u32);
type FnGlDeleteQueries = unsafe extern "C" fn(i32, *const u32);
type FnGlBeginQuery = unsafe extern "C" fn(u32, u32);
type FnGlEndQuery = unsafe extern "C" fn(u32);
type FnGlQueryCounter = unsafe extern "C" fn(u32, u32);
type FnGlGetQueryObjectui64v = unsafe extern "C" fn(u32, u32, *mut u64);
type FnGlCullFace = unsafe extern "C" fn(u32);
type FnGlFrontFace = unsafe extern "C" fn(u32);
type FnGlBlendFuncSeparate = unsafe extern "C" fn(u32, u32, u32, u32);
type FnGlBlendFuncSeparatei = unsafe extern "C" fn(u32, u32, u32, u32, u32);
type FnGlBlendEquationSeparate = unsafe extern "C" fn(u32, u32);
type FnGlBlendEquationSeparatei = unsafe extern "C" fn(u32, u32, u32);
type FnGlBlendColor = unsafe extern "C" fn(f32, f32, f32, f32);
type FnGlLogicOp = unsafe extern "C" fn(u32);
type FnGlColorMask = unsafe extern "C" fn(u8, u8, u8, u8);
type FnGlColorMaski = unsafe extern "C" fn(u32, u8, u8, u8, u8);
type FnGlPolygonMode = unsafe extern "C" fn(u32, u32);
type FnGlGetString = unsafe extern "C" fn(u32) -> *const u8;

struct Gl11Backend {
    dpy: *mut c_void,
    ctx: *mut c_void,
    surf: *mut c_void,
    _gbm: Option<GbmApi>,
    make_current: FnEglMakeCurrent,
    egl_get_error: FnEglGetError,
    viewport: FnGlViewport,
    depth_range_f: FnGlDepthRangef,
    scissor: FnGlScissor,
    enable: FnGlEnable,
    disable: FnGlDisable,
    enable_i: FnGlEnablei,
    disable_i: FnGlDisablei,
    polygon_offset: FnGlPolygonOffset,
    clear_buffer_fv: FnGlClearBufferfv,
    clear_buffer_fi: FnGlClearBufferfi,
    clear_buffer_iv: FnGlClearBufferiv,
    clear_buffer_uiv: FnGlClearBufferuiv,
    read_pixels: FnGlReadPixels,
    get_error: unsafe extern "C" fn() -> u32,
    check_framebuffer: unsafe extern "C" fn(u32) -> u32,
    flush: FnGlFlush,
    pixel_store_i: FnGlPixelStorei,
    gen_textures: FnGlGenTextures,
    delete_textures: FnGlDeleteTextures,
    active_texture: FnGlActiveTexture,
    bind_texture: FnGlBindTexture,
    tex_param_i: FnGlTexParameteri,
    tex_param_f: FnGlTexParameterf,
    tex_image_1d: FnGlTexImage1D,
    tex_sub_image_1d: FnGlTexSubImage1D,
    tex_image_2d: FnGlTexImage2D,
    tex_sub_image_2d: FnGlTexSubImage2D,
    tex_image_3d: FnGlTexImage3D,
    tex_sub_image_3d: FnGlTexSubImage3D,
    tex_image_2d_ms: FnGlTexImage2DMultisample,
    tex_image_3d_ms: FnGlTexImage3DMultisample,
    tex_buffer: FnGlTexBuffer,
    tex_buffer_range: Option<FnGlTexBufferRange>,
    compressed_tex_image_2d: FnGlCompressedTexImage2D,
    compressed_tex_sub_image_2d: FnGlCompressedTexSubImage2D,
    compressed_tex_image_3d: FnGlCompressedTexImage3D,
    compressed_tex_sub_image_3d: FnGlCompressedTexSubImage3D,
    copy_image_sub_data: FnGlCopyImageSubData,
    gen_mipmap: FnGlGenerateMipmap,
    gen_samplers: FnGlGenSamplers,
    delete_samplers: FnGlDeleteSamplers,
    bind_sampler: FnGlBindSampler,
    sampler_param_i: FnGlSamplerParameteri,
    sampler_param_f: FnGlSamplerParameterf,
    sampler_param_fv: FnGlSamplerParameterfv,
    bind_image_texture: FnGlBindImageTexture,
    gen_fbos: FnGlGenFramebuffers,
    bind_fbo: FnGlBindFramebuffer,
    fbo_tex_2d: FnGlFramebufferTexture2D,
    fbo_tex_layer: FnGlFramebufferTextureLayer,
    draw_buffers: FnGlDrawBuffers,
    blit_fbo: FnGlBlitFramebuffer,
    gen_buffers: FnGlGenBuffers,
    delete_buffers: FnGlDeleteBuffers,
    bind_buffer: FnGlBindBuffer,
    bind_buffer_base: FnGlBindBufferBase,
    bind_buffer_range: FnGlBindBufferRange,
    buffer_data: FnGlBufferData,
    buffer_sub_data: FnGlBufferSubData,
    get_buffer_sub_data: FnGlGetBufferSubData,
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
    draw_arrays_inst_base: Option<FnGlDrawArraysInstancedBaseInstance>,
    draw_elems_base: FnGlDrawElementsBaseVertex,
    draw_elems_inst_base: FnGlDrawElementsInstancedBaseVertex,
    draw_elems_inst_base_inst: Option<FnGlDrawElementsInstancedBaseVertexBaseInstance>,
    draw_arrays_indirect: Option<FnGlDrawArraysIndirect>,
    draw_elems_indirect: Option<FnGlDrawElementsIndirect>,
    dispatch_compute: FnGlDispatchCompute,
    dispatch_compute_indirect: Option<FnGlDispatchComputeIndirect>,
    memory_barrier: FnGlMemoryBarrier,
    depth_func: FnGlDepthFunc,
    depth_mask: FnGlDepthMask,
    stencil_mask: FnGlStencilMask,
    stencil_func_sep: FnGlStencilFuncSeparate,
    stencil_op_sep: FnGlStencilOpSeparate,
    gen_queries: FnGlGenQueries,
    delete_queries: FnGlDeleteQueries,
    begin_query: FnGlBeginQuery,
    end_query: FnGlEndQuery,
    query_counter: Option<FnGlQueryCounter>,
    get_query_obj_ui64v: FnGlGetQueryObjectui64v,
    cull_face: FnGlCullFace,
    front_face: FnGlFrontFace,
    blend_func_sep: FnGlBlendFuncSeparate,
    blend_func_sep_i: FnGlBlendFuncSeparatei,
    blend_eq_sep: FnGlBlendEquationSeparate,
    blend_eq_sep_i: FnGlBlendEquationSeparatei,
    blend_color: FnGlBlendColor,
    logic_op: FnGlLogicOp,
    color_mask: FnGlColorMask,
    color_mask_i: FnGlColorMaski,
    polygon_mode: FnGlPolygonMode,
    vao: u32,
    enabled_attrib_mask: Cell<u32>,
    work_fbo: u32,
    /// For clears and copies, of colours and of depth, each to read and to draw. A framebuffer keeps what was attached before,
    /// and OpenGL refuses one whose attachments do not fit together: the one that programs draw with is not for this.
    side_fbos: [[u32; 2]; 2],
    // Keep display transfers independent of the draw pipeline's MRT/depth state.
    present_fbos: [u32; 2],
    default_tex_2d: u32,
    is_virgl: bool,
}
unsafe impl Send for Gl11Backend {}

/// QEMU's host `virglrenderer` emits `gl_SampleMaskIn[0]` without the GLSL 4.00 /
/// `GL_ARB_sample_shading` declaration when translating TGSI shaders, failing shader
/// compilation (`DRAW_VBO: 127`) and permanently dropping subsequent rendering in the
/// context. Replace it with `1` (exact for single-sample render targets) on `virgl`.
fn patch_virgl_fragment_glsl(is_virgl: bool, src: &str) -> std::borrow::Cow<'_, str> {
    if is_virgl && src.contains("gl_SampleMaskIn[0]") {
        std::borrow::Cow::Owned(src.replace("gl_SampleMaskIn[0]", "1"))
    } else {
        std::borrow::Cow::Borrowed(src)
    }
}

impl Gl11Backend {
    #[allow(clippy::missing_transmute_annotations)]
    fn init() -> Option<Self> {
        let lib_egl = unsafe { dlopen(c"libEGL.so.1".as_ptr(), RTLD_LAZY | RTLD_GLOBAL) };
        let mut lib_gl = unsafe { dlopen(c"libOpenGL.so.0".as_ptr(), RTLD_LAZY | RTLD_GLOBAL) };
        if lib_gl.is_null() {
            lib_gl = unsafe { dlopen(c"libGL.so.1".as_ptr(), RTLD_LAZY | RTLD_GLOBAL) };
        }
        if lib_egl.is_null() || lib_gl.is_null() {
            eprintln!(
                "[glassbone-d3d11] failed to dlopen EGL/GL (libEGL={}, libGL={})",
                !lib_egl.is_null(),
                !lib_gl.is_null()
            );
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

            let destroy_ctx: unsafe extern "C" fn(*mut c_void, *mut c_void) -> u32 =
                core::mem::transmute(egl_sym("eglDestroyContext"));
            let destroy_surf: unsafe extern "C" fn(*mut c_void, *mut c_void) -> u32 =
                core::mem::transmute(egl_sym("eglDestroySurface"));
            let terminate: unsafe extern "C" fn(*mut c_void) -> u32 =
                core::mem::transmute(egl_sym("eglTerminate"));
            let egl_error: unsafe extern "C" fn() -> u32 =
                core::mem::transmute(egl_sym("eglGetError"));
            if bind_api(EGL_OPENGL_API) == 0 {
                eprintln!("[glassbone-d3d11] eglBindAPI failed ({:#x})", egl_error());
                return None;
            }
            // GBM may still select a hardware driver when Mesa software rendering
            // was explicitly requested. In that case go straight to surfaceless EGL.
            let software = std::env::var("LIBGL_ALWAYS_SOFTWARE").is_ok_and(|s| {
                matches!(s.to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on")
            });
            let mut gbm_api = None;
            if !software {
                let lib = dlopen(c"libgbm.so.1".as_ptr(), RTLD_LAZY | RTLD_GLOBAL);
                if !lib.is_null() {
                    let create = dlsym(lib, c"gbm_create_device".as_ptr());
                    let destroy = dlsym(lib, c"gbm_device_destroy".as_ptr());
                    if !create.is_null() && !destroy.is_null() {
                        let create: FnGbmCreateDevice = core::mem::transmute(create);
                        const RENDER_NODES: [&core::ffi::CStr; 4] = [
                            c"/dev/dri/renderD128",
                            c"/dev/dri/renderD129",
                            c"/dev/dri/renderD130",
                            c"/dev/dri/renderD131",
                        ];
                        for node in RENDER_NODES {
                            let drm_fd = open(node.as_ptr(), 2 | 0x80000); // O_RDWR | O_CLOEXEC
                            if drm_fd >= 0 {
                                let dev = create(drm_fd);
                                if dev.is_null() {
                                    close(drm_fd);
                                } else {
                                    gbm_api = Some(GbmApi {
                                        drm_fd,
                                        dev,
                                        destroy_device: core::mem::transmute(destroy),
                                    });
                                    break;
                                }
                            }
                        }
                    }
                }
            }
            let try_make_ctx_43 = |dpy: *mut c_void, cfg: *mut c_void, surf: *mut c_void| {
                // Request EGL_CONTEXT_RELEASE_BEHAVIOR_NONE_KHR when supported so releasing the
                // context between DDI calls does not trigger an implicit glFlush() on every draw.
                let ctx_attrs_43_no_flush = [
                    EGL_CONTEXT_MAJOR_VERSION,
                    4,
                    EGL_CONTEXT_MINOR_VERSION,
                    3,
                    EGL_CONTEXT_OPENGL_PROFILE_MASK,
                    EGL_CONTEXT_OPENGL_CORE_PROFILE_BIT,
                    EGL_CONTEXT_RELEASE_BEHAVIOR_KHR,
                    EGL_CONTEXT_RELEASE_BEHAVIOR_NONE_KHR,
                    EGL_NONE,
                ];
                let ctx_attrs_43 = [
                    EGL_CONTEXT_MAJOR_VERSION,
                    4,
                    EGL_CONTEXT_MINOR_VERSION,
                    3,
                    EGL_CONTEXT_OPENGL_PROFILE_MASK,
                    EGL_CONTEXT_OPENGL_CORE_PROFILE_BIT,
                    EGL_NONE,
                ];
                let mut no_flush = true;
                let mut ctx = create_ctx(dpy, cfg, ptr::null_mut(), ctx_attrs_43_no_flush.as_ptr());
                if ctx.is_null() {
                    no_flush = false;
                    ctx = create_ctx(dpy, cfg, ptr::null_mut(), ctx_attrs_43.as_ptr());
                }
                if ctx.is_null() || make_current(dpy, surf, surf, ctx) == 0 {
                    if !ctx.is_null() {
                        destroy_ctx(dpy, ctx);
                    }
                    return None;
                }
                Some((ctx, no_flush))
            };
            let try_context = |dpy: *mut c_void, gbm: bool| {
                let cfg_attrs_minimal = [
                    EGL_RENDERABLE_TYPE,
                    EGL_OPENGL_BIT,
                    EGL_RED_SIZE,
                    8,
                    EGL_GREEN_SIZE,
                    8,
                    EGL_BLUE_SIZE,
                    8,
                    EGL_NONE,
                ];
                let cfg_attrs_pbuf = [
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
                // On non-GBM displays (surfaceless / device), prefer a small pbuffer when
                // available, then fall back to EGL_NO_SURFACE (EGL_KHR_surfaceless_context)
                // because all D3D11 rendering targets FBOs.
                if !gbm {
                    let mut cfg: *mut c_void = ptr::null_mut();
                    let mut ncfg = 0i32;
                    if choose_cfg(dpy, cfg_attrs_pbuf.as_ptr(), &mut cfg, 1, &mut ncfg) != 0
                        && ncfg > 0
                    {
                        let pbuf_attrs = [EGL_WIDTH, 16, EGL_HEIGHT, 16, EGL_NONE];
                        let surf = create_pbuf(dpy, cfg, pbuf_attrs.as_ptr());
                        if !surf.is_null() {
                            if let Some((ctx, no_flush)) = try_make_ctx_43(dpy, cfg, surf) {
                                return Some((ctx, surf, no_flush));
                            }
                            destroy_surf(dpy, surf);
                        }
                    }
                }
                let mut cfg: *mut c_void = ptr::null_mut();
                let mut ncfg = 0i32;
                if choose_cfg(dpy, cfg_attrs_minimal.as_ptr(), &mut cfg, 1, &mut ncfg) == 0
                    || ncfg == 0
                {
                    eprintln!(
                        "[glassbone-d3d11] GL 4.3 chooseConfig failed (gbm={gbm}, EGL={:#x})",
                        egl_error()
                    );
                    return None;
                }
                if let Some((ctx, no_flush)) = try_make_ctx_43(dpy, cfg, ptr::null_mut()) {
                    return Some((ctx, ptr::null_mut(), no_flush));
                }
                eprintln!(
                    "[glassbone-d3d11] GL 4.3 context failed (gbm={gbm}, EGL={:#x})",
                    egl_error()
                );
                None
            };

            // The renderer uses core 4.3 features. An unconstrained context can
            // silently be 2.1 and turn the first frame into GL_INVALID_ENUM.
            let mut found = None;
            loop {
                let dpy = match &gbm_api {
                    Some(gbm) => get_plat_dpy(EGL_PLATFORM_GBM_MESA, gbm.dev, ptr::null()),
                    None => {
                        get_plat_dpy(EGL_PLATFORM_SURFACELESS_MESA, ptr::null_mut(), ptr::null())
                    }
                };
                let (mut major, mut minor) = (0, 0);
                if !dpy.is_null() && egl_init(dpy, &mut major, &mut minor) != 0 {
                    if let Some((ctx, surf, no_flush)) = try_context(dpy, gbm_api.is_some()) {
                        found = Some((dpy, ctx, surf, no_flush));
                        break;
                    }
                    // Only the display bound to our private GBM device belongs to us.
                    if gbm_api.is_some() {
                        terminate(dpy);
                    }
                }
                if gbm_api.take().is_none() {
                    break;
                }
                eprintln!("[glassbone-d3d11] retrying GL 4.3 on surfaceless EGL");
            }
            // Final fallback: enumerate EGL devices via EGL_EXT_device_enumeration and
            // try EGL_MESA_device_software (llvmpipe) first so headless/virgl hosts
            // without hardware GL 4.3 still succeed without mutating process env vars.
            if found.is_none() {
                let q_devs_ptr = get_proc(c"eglQueryDevicesEXT".as_ptr());
                if !q_devs_ptr.is_null() {
                    type FnEglQueryDevicesExt =
                        unsafe extern "C" fn(i32, *mut *mut c_void, *mut i32) -> u32;
                    type FnEglQueryDevStrExt =
                        unsafe extern "C" fn(*mut c_void, i32) -> *const c_char;
                    let query_devs: FnEglQueryDevicesExt = core::mem::transmute(q_devs_ptr);
                    let q_str_ptr = get_proc(c"eglQueryDeviceStringEXT".as_ptr());
                    let query_str: Option<FnEglQueryDevStrExt> =
                        (!q_str_ptr.is_null()).then(|| {
                            core::mem::transmute::<*mut c_void, FnEglQueryDevStrExt>(q_str_ptr)
                        });
                    let mut devs = [ptr::null_mut(); 16];
                    let mut ndevs = 0i32;
                    if query_devs(devs.len() as i32, devs.as_mut_ptr(), &mut ndevs) != 0
                        && ndevs > 0
                    {
                        let count = (ndevs as usize).min(devs.len());
                        let is_sw = |dev: *mut c_void| -> bool {
                            let Some(qs) = query_str else {
                                return false;
                            };
                            let s = qs(dev, EGL_EXTENSIONS);
                            !s.is_null()
                                && core::ffi::CStr::from_ptr(s)
                                    .to_str()
                                    .is_ok_and(|ext| ext.contains("EGL_MESA_device_software"))
                        };
                        'dev_search: for prefer_sw in [true, false] {
                            for &dev in &devs[..count] {
                                if dev.is_null() || is_sw(dev) != prefer_sw {
                                    continue;
                                }
                                let dpy = get_plat_dpy(EGL_PLATFORM_DEVICE_EXT, dev, ptr::null());
                                let (mut major, mut minor) = (0, 0);
                                if !dpy.is_null()
                                    && egl_init(dpy, &mut major, &mut minor) != 0
                                    && let Some((ctx, surf, no_flush)) = try_context(dpy, false)
                                {
                                    found = Some((dpy, ctx, surf, no_flush));
                                    break 'dev_search;
                                }
                            }
                        }
                    }
                }
            }
            let Some((dpy, ctx, surf, no_flush)) = found else {
                eprintln!(
                    "[glassbone-d3d11] no EGL OpenGL 4.3 backend available (EGL={:#x})",
                    egl_error()
                );
                return None;
            };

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
            eprintln!(
                "[glassbone-d3d11] Mesa EGL renderer {rstr} / {vstr} (gbm={}, no_flush={no_flush})",
                gbm_api.is_some()
            );

            let mut be = Self {
                dpy,
                ctx,
                surf,
                _gbm: gbm_api,
                make_current,
                egl_get_error: egl_error,
                viewport: core::mem::transmute(gl_sym("glViewport")),
                depth_range_f: core::mem::transmute(gl_sym("glDepthRangef")),
                scissor: core::mem::transmute(gl_sym("glScissor")),
                enable: core::mem::transmute(gl_sym("glEnable")),
                disable: core::mem::transmute(gl_sym("glDisable")),
                enable_i: core::mem::transmute(gl_sym("glEnablei")),
                disable_i: core::mem::transmute(gl_sym("glDisablei")),
                polygon_offset: core::mem::transmute(gl_sym("glPolygonOffset")),
                clear_buffer_fv: core::mem::transmute(gl_sym("glClearBufferfv")),
                clear_buffer_fi: core::mem::transmute(gl_sym("glClearBufferfi")),
                clear_buffer_iv: core::mem::transmute(gl_sym("glClearBufferiv")),
                clear_buffer_uiv: core::mem::transmute(gl_sym("glClearBufferuiv")),
                read_pixels: core::mem::transmute(gl_sym("glReadPixels")),
                get_error: core::mem::transmute(gl_sym("glGetError")),
                check_framebuffer: core::mem::transmute(gl_sym("glCheckFramebufferStatus")),
                flush: core::mem::transmute(gl_sym("glFlush")),
                pixel_store_i: core::mem::transmute(gl_sym("glPixelStorei")),
                gen_textures: core::mem::transmute(gl_sym("glGenTextures")),
                delete_textures: core::mem::transmute(gl_sym("glDeleteTextures")),
                active_texture: core::mem::transmute(gl_sym("glActiveTexture")),
                bind_texture: core::mem::transmute(gl_sym("glBindTexture")),
                tex_param_i: core::mem::transmute(gl_sym("glTexParameteri")),
                tex_param_f: core::mem::transmute(gl_sym("glTexParameterf")),
                tex_image_1d: core::mem::transmute(gl_sym("glTexImage1D")),
                tex_sub_image_1d: core::mem::transmute(gl_sym("glTexSubImage1D")),
                tex_image_2d: core::mem::transmute(gl_sym("glTexImage2D")),
                tex_sub_image_2d: core::mem::transmute(gl_sym("glTexSubImage2D")),
                tex_image_3d: core::mem::transmute(gl_sym("glTexImage3D")),
                tex_sub_image_3d: core::mem::transmute(gl_sym("glTexSubImage3D")),
                tex_image_2d_ms: core::mem::transmute(gl_sym("glTexImage2DMultisample")),
                tex_image_3d_ms: core::mem::transmute(gl_sym("glTexImage3DMultisample")),
                tex_buffer: core::mem::transmute(gl_sym("glTexBuffer")),
                tex_buffer_range: {
                    let p = gl_sym("glTexBufferRange");
                    if p.is_null() {
                        None
                    } else {
                        Some(core::mem::transmute(p))
                    }
                },
                compressed_tex_image_2d: core::mem::transmute(gl_sym("glCompressedTexImage2D")),
                compressed_tex_sub_image_2d: core::mem::transmute(gl_sym(
                    "glCompressedTexSubImage2D",
                )),
                compressed_tex_image_3d: core::mem::transmute(gl_sym("glCompressedTexImage3D")),
                compressed_tex_sub_image_3d: core::mem::transmute(gl_sym(
                    "glCompressedTexSubImage3D",
                )),
                copy_image_sub_data: core::mem::transmute(gl_sym("glCopyImageSubData")),
                gen_mipmap: core::mem::transmute(gl_sym("glGenerateMipmap")),
                gen_samplers: core::mem::transmute(gl_sym("glGenSamplers")),
                delete_samplers: core::mem::transmute(gl_sym("glDeleteSamplers")),
                bind_sampler: core::mem::transmute(gl_sym("glBindSampler")),
                sampler_param_i: core::mem::transmute(gl_sym("glSamplerParameteri")),
                sampler_param_f: core::mem::transmute(gl_sym("glSamplerParameterf")),
                sampler_param_fv: core::mem::transmute(gl_sym("glSamplerParameterfv")),
                bind_image_texture: core::mem::transmute(gl_sym("glBindImageTexture")),
                gen_fbos: core::mem::transmute(gl_sym("glGenFramebuffers")),
                bind_fbo: core::mem::transmute(gl_sym("glBindFramebuffer")),
                fbo_tex_2d: core::mem::transmute(gl_sym("glFramebufferTexture2D")),
                fbo_tex_layer: core::mem::transmute(gl_sym("glFramebufferTextureLayer")),
                draw_buffers: core::mem::transmute(gl_sym("glDrawBuffers")),
                blit_fbo: core::mem::transmute(gl_sym("glBlitFramebuffer")),
                gen_buffers: core::mem::transmute(gl_sym("glGenBuffers")),
                delete_buffers: core::mem::transmute(gl_sym("glDeleteBuffers")),
                bind_buffer: core::mem::transmute(gl_sym("glBindBuffer")),
                bind_buffer_base: core::mem::transmute(gl_sym("glBindBufferBase")),
                bind_buffer_range: core::mem::transmute(gl_sym("glBindBufferRange")),
                buffer_data: core::mem::transmute(gl_sym("glBufferData")),
                buffer_sub_data: core::mem::transmute(gl_sym("glBufferSubData")),
                get_buffer_sub_data: core::mem::transmute(gl_sym("glGetBufferSubData")),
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
                draw_arrays_inst_base: {
                    let p = gl_sym("glDrawArraysInstancedBaseInstance");
                    if p.is_null() {
                        None
                    } else {
                        Some(core::mem::transmute(p))
                    }
                },
                draw_elems_base: core::mem::transmute(gl_sym("glDrawElementsBaseVertex")),
                draw_elems_inst_base: core::mem::transmute(gl_sym(
                    "glDrawElementsInstancedBaseVertex",
                )),
                draw_elems_inst_base_inst: {
                    let p = gl_sym("glDrawElementsInstancedBaseVertexBaseInstance");
                    if p.is_null() {
                        None
                    } else {
                        Some(core::mem::transmute(p))
                    }
                },
                draw_arrays_indirect: {
                    let p = gl_sym("glDrawArraysIndirect");
                    if p.is_null() {
                        None
                    } else {
                        Some(core::mem::transmute(p))
                    }
                },
                draw_elems_indirect: {
                    let p = gl_sym("glDrawElementsIndirect");
                    if p.is_null() {
                        None
                    } else {
                        Some(core::mem::transmute(p))
                    }
                },
                dispatch_compute: core::mem::transmute(gl_sym("glDispatchCompute")),
                dispatch_compute_indirect: {
                    let p = gl_sym("glDispatchComputeIndirect");
                    if p.is_null() {
                        None
                    } else {
                        Some(core::mem::transmute(p))
                    }
                },
                memory_barrier: core::mem::transmute(gl_sym("glMemoryBarrier")),
                depth_func: core::mem::transmute(gl_sym("glDepthFunc")),
                depth_mask: core::mem::transmute(gl_sym("glDepthMask")),
                stencil_mask: core::mem::transmute(gl_sym("glStencilMask")),
                stencil_func_sep: core::mem::transmute(gl_sym("glStencilFuncSeparate")),
                stencil_op_sep: core::mem::transmute(gl_sym("glStencilOpSeparate")),
                gen_queries: core::mem::transmute(gl_sym("glGenQueries")),
                delete_queries: core::mem::transmute(gl_sym("glDeleteQueries")),
                begin_query: core::mem::transmute(gl_sym("glBeginQuery")),
                end_query: core::mem::transmute(gl_sym("glEndQuery")),
                query_counter: {
                    let p = gl_sym("glQueryCounter");
                    if p.is_null() {
                        None
                    } else {
                        Some(core::mem::transmute(p))
                    }
                },
                get_query_obj_ui64v: core::mem::transmute(gl_sym("glGetQueryObjectui64v")),
                cull_face: core::mem::transmute(gl_sym("glCullFace")),
                front_face: core::mem::transmute(gl_sym("glFrontFace")),
                blend_func_sep: core::mem::transmute(gl_sym("glBlendFuncSeparate")),
                blend_func_sep_i: core::mem::transmute(gl_sym("glBlendFuncSeparatei")),
                blend_eq_sep: core::mem::transmute(gl_sym("glBlendEquationSeparate")),
                blend_eq_sep_i: core::mem::transmute(gl_sym("glBlendEquationSeparatei")),
                blend_color: core::mem::transmute(gl_sym("glBlendColor")),
                logic_op: core::mem::transmute(gl_sym("glLogicOp")),
                color_mask: core::mem::transmute(gl_sym("glColorMask")),
                color_mask_i: core::mem::transmute(gl_sym("glColorMaski")),
                polygon_mode: core::mem::transmute(gl_sym("glPolygonMode")),
                vao: 0,
                enabled_attrib_mask: Cell::new(0),
                work_fbo: 0,
                side_fbos: [[0; 2]; 2],
                present_fbos: [0; 2],
                default_tex_2d: 0,
                is_virgl: rstr.contains("virgl"),
            };

            (be.gen_vaos)(1, &mut be.vao);
            (be.bind_vao)(be.vao);
            (be.enable)(0x8D69); // GL_PRIMITIVE_RESTART_FIXED_INDEX (D3D11 strip-cut 0xFFFF / 0xFFFFFFFF)
            (be.gen_fbos)(1, &mut be.work_fbo);
            for (depth, side) in be.side_fbos.iter_mut().enumerate() {
                (be.gen_fbos)(2, side.as_mut_ptr());
                for fbo in side {
                    (be.bind_fbo)(GL_FRAMEBUFFER, *fbo);
                    let drawn = if depth != 0 {
                        GL_NONE
                    } else {
                        GL_COLOR_ATTACHMENT0
                    };
                    (be.draw_buffers)(1, &drawn);
                }
            }
            (be.gen_fbos)(2, be.present_fbos.as_mut_ptr());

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
            let err = (be.get_error)();
            if err != 0 {
                eprintln!("[glassbone-d3d11] GL setup failed (GL={err:#x})");
                be.release_current();
                destroy_ctx(dpy, ctx);
                if !surf.is_null() {
                    destroy_surf(dpy, surf);
                }
                if be._gbm.is_some() {
                    terminate(dpy);
                }
                return None;
            }
            Some(be)
        }
    }

    fn ensure_current(&self) -> bool {
        if unsafe { (self.make_current)(self.dpy, self.surf, self.surf, self.ctx) != 0 } {
            true
        } else {
            eprintln!(
                "[glassbone-d3d11] eglMakeCurrent failed (EGL={:#x})",
                unsafe { (self.egl_get_error)() }
            );
            false
        }
    }

    fn release_current(&self) {
        unsafe {
            (self.make_current)(self.dpy, ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
        }
    }

    fn compile_gl_shader(&self, stage: u32, src: &str) -> Result<u32, String> {
        let patched;
        let src = if self.is_virgl && stage == GL_FRAGMENT_SHADER {
            patched = patch_virgl_fragment_glsl(true, src);
            patched.as_ref()
        } else {
            src
        };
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

    fn match_vs_interp_qualifiers(vs_src: &str, ps_src: &str) -> String {
        // GLSL 4.30 requires interpolation qualifiers (flat / noperspective) to match
        // identically between VS outputs and PS inputs at the same location.
        let mut ps_quals: HashMap<u32, &'static str> = HashMap::new();
        for line in ps_src.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("layout(location = ")
                && let Some((loc_str, after)) = rest.split_once(") ")
                && let Ok(loc) = loc_str.parse::<u32>()
            {
                if after.starts_with("flat ") {
                    ps_quals.insert(loc, "flat ");
                } else if after.starts_with("noperspective ") {
                    ps_quals.insert(loc, "noperspective ");
                } else if after.starts_with("in ")
                    || after.starts_with("centroid ")
                    || after.starts_with("sample ")
                {
                    ps_quals.insert(loc, "");
                }
            }
        }
        if ps_quals.is_empty() {
            return vs_src.to_string();
        }
        let mut out = String::with_capacity(vs_src.len() + 64);
        for line in vs_src.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("layout(location = ")
                && let Some((loc_str, after)) = rest.split_once(") ")
                && let Ok(loc) = loc_str.parse::<u32>()
                && let Some(&qual) = ps_quals.get(&loc)
                && (after.starts_with("out ")
                    || after.starts_with("flat out ")
                    || after.starts_with("noperspective out "))
            {
                let decl = after
                    .strip_prefix("flat ")
                    .or_else(|| after.strip_prefix("noperspective "))
                    .unwrap_or(after);
                out.push_str("layout(location = ");
                out.push_str(loc_str);
                out.push_str(") ");
                out.push_str(qual);
                out.push_str(decl);
                out.push('\n');
                continue;
            }
            out.push_str(line);
            out.push('\n');
        }
        out
    }

    fn link_graphics_program(&self, vs_src: &str, ps_src: &str) -> Result<u32, String> {
        let patched_vs = Self::match_vs_interp_qualifiers(vs_src, ps_src);
        let vs = self
            .compile_gl_shader(GL_VERTEX_SHADER, &patched_vs)
            .map_err(|e| format!("VS compile: {e}"))?;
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
    is_compressed: bool,
    block_bytes: u32,
    is_srgb: bool,
    is_integer: bool,
}

impl GlFormatInfo {
    const fn uncompressed(internal: u32, format: u32, ty: u32, bpp: u32) -> Self {
        Self {
            internal,
            format,
            ty,
            bpp,
            is_depth: false,
            has_stencil: false,
            is_compressed: false,
            block_bytes: 0,
            is_srgb: false,
            is_integer: false,
        }
    }

    const fn srgb(internal: u32, format: u32, ty: u32, bpp: u32) -> Self {
        Self {
            internal,
            format,
            ty,
            bpp,
            is_depth: false,
            has_stencil: false,
            is_compressed: false,
            block_bytes: 0,
            is_srgb: true,
            is_integer: false,
        }
    }

    const fn integer(internal: u32, format: u32, ty: u32, bpp: u32) -> Self {
        Self {
            internal,
            format,
            ty,
            bpp,
            is_depth: false,
            has_stencil: false,
            is_compressed: false,
            block_bytes: 0,
            is_srgb: false,
            is_integer: true,
        }
    }

    const fn depth(internal: u32, format: u32, ty: u32, bpp: u32, has_stencil: bool) -> Self {
        Self {
            internal,
            format,
            ty,
            bpp,
            is_depth: true,
            has_stencil,
            is_compressed: false,
            block_bytes: 0,
            is_srgb: false,
            is_integer: false,
        }
    }

    const fn compressed(internal: u32, block_bytes: u32, is_srgb: bool) -> Self {
        Self {
            internal,
            format: GL_RGBA,
            ty: GL_UNSIGNED_BYTE,
            bpp: 0,
            is_depth: false,
            has_stencil: false,
            is_compressed: true,
            block_bytes,
            is_srgb,
            is_integer: false,
        }
    }

    fn subresource_layout(self, width: u32, height: u32, depth: u32) -> (u32, u32, usize) {
        let w = width.max(1);
        let h = height.max(1);
        let d = depth.max(1);
        if self.is_compressed {
            let bx = w.div_ceil(4).max(1);
            let by = h.div_ceil(4).max(1);
            let row_pitch = bx.saturating_mul(self.block_bytes);
            let slice_pitch = row_pitch.saturating_mul(by);
            let total = (slice_pitch as usize).saturating_mul(d as usize);
            (row_pitch, slice_pitch, total.max(self.block_bytes as usize))
        } else {
            let row_pitch = w.saturating_mul(self.bpp.max(1));
            let slice_pitch = row_pitch.saturating_mul(h);
            let total = (slice_pitch as usize).saturating_mul(d as usize);
            (row_pitch, slice_pitch, total.max(4))
        }
    }
}

fn dxgi_format_to_gl(fmt: u32, bind_flags: u32) -> GlFormatInfo {
    let want_depth = (bind_flags & 0x40) != 0; // D3D10_DDI_BIND_DEPTH_STENCIL
    match fmt {
        // R32G32B32A32 family (1..=4)
        1 | 2 => GlFormatInfo::uncompressed(GL_RGBA32F, GL_RGBA, GL_FLOAT, 16),
        3 => GlFormatInfo::integer(GL_RGBA32UI, GL_RGBA_INTEGER, GL_UNSIGNED_INT, 16),
        4 => GlFormatInfo::integer(GL_RGBA32I, GL_RGBA_INTEGER, GL_INT, 16),
        // R32G32B32 family (5..=8)
        5 | 6 => GlFormatInfo::uncompressed(GL_RGB32F, GL_RGB, GL_FLOAT, 12),
        7 => GlFormatInfo::integer(GL_RGB32UI, GL_RGB_INTEGER, GL_UNSIGNED_INT, 12),
        8 => GlFormatInfo::integer(GL_RGB32I, GL_RGB_INTEGER, GL_INT, 12),
        // R16G16B16A16 family (9..=14)
        9 | 10 => GlFormatInfo::uncompressed(GL_RGBA16F, GL_RGBA, GL_HALF_FLOAT, 8),
        11 => GlFormatInfo::uncompressed(GL_RGBA16, GL_RGBA, GL_UNSIGNED_SHORT, 8),
        12 => GlFormatInfo::integer(GL_RGBA16UI, GL_RGBA_INTEGER, GL_UNSIGNED_SHORT, 8),
        13 => GlFormatInfo::uncompressed(GL_RGBA16_SNORM, GL_RGBA, GL_SHORT, 8),
        14 => GlFormatInfo::integer(GL_RGBA16I, GL_RGBA_INTEGER, GL_SHORT, 8),
        // R32G32 family (15..=18)
        15 | 16 => GlFormatInfo::uncompressed(GL_RG32F, GL_RG, GL_FLOAT, 8),
        17 => GlFormatInfo::integer(GL_RG32UI, GL_RG_INTEGER, GL_UNSIGNED_INT, 8),
        18 => GlFormatInfo::integer(GL_RG32I, GL_RG_INTEGER, GL_INT, 8),
        // D32_FLOAT_S8X24_UINT / R32G8X24_TYPELESS / R32_FLOAT_X8X24_TYPELESS / X32_TYPELESS_G8X24_UINT (19..=22)
        19..=22 => GlFormatInfo::depth(
            GL_DEPTH32F_STENCIL8,
            GL_DEPTH_STENCIL,
            GL_FLOAT_32_UNSIGNED_INT_24_8_REV,
            8,
            true,
        ),
        // R10G10B10A2 family (23..=25)
        23 | 24 => {
            GlFormatInfo::uncompressed(GL_RGB10_A2, GL_RGBA, GL_UNSIGNED_INT_2_10_10_10_REV, 4)
        }
        25 => GlFormatInfo::integer(
            GL_RGB10_A2UI,
            GL_RGBA_INTEGER,
            GL_UNSIGNED_INT_2_10_10_10_REV,
            4,
        ),
        // R11G11B10_FLOAT (26)
        26 => GlFormatInfo::uncompressed(
            GL_R11F_G11F_B10F,
            GL_RGB,
            GL_UNSIGNED_INT_10F_11F_11F_REV,
            4,
        ),
        // R8G8B8A8 family (27..=32)
        27 | 28 => GlFormatInfo::uncompressed(GL_RGBA8, GL_RGBA, GL_UNSIGNED_BYTE, 4),
        29 => GlFormatInfo::srgb(GL_SRGB8_ALPHA8, GL_RGBA, GL_UNSIGNED_BYTE, 4),
        30 => GlFormatInfo::integer(GL_RGBA8UI, GL_RGBA_INTEGER, GL_UNSIGNED_BYTE, 4),
        31 => GlFormatInfo::uncompressed(GL_RGBA8_SNORM, GL_RGBA, GL_BYTE, 4),
        32 => GlFormatInfo::integer(GL_RGBA8I, GL_RGBA_INTEGER, GL_BYTE, 4),
        // R16G16 family (33..=38)
        33 | 34 => GlFormatInfo::uncompressed(GL_RG16F, GL_RG, GL_HALF_FLOAT, 4),
        35 => GlFormatInfo::uncompressed(GL_RG16, GL_RG, GL_UNSIGNED_SHORT, 4),
        36 => GlFormatInfo::integer(GL_RG16UI, GL_RG_INTEGER, GL_UNSIGNED_SHORT, 4),
        37 => GlFormatInfo::uncompressed(GL_RG16_SNORM, GL_RG, GL_SHORT, 4),
        38 => GlFormatInfo::integer(GL_RG16I, GL_RG_INTEGER, GL_SHORT, 4),
        // R32_TYPELESS (39) — depth when DSV-bound (shadow maps), else R32F
        39 => {
            if want_depth {
                GlFormatInfo::depth(
                    GL_DEPTH_COMPONENT32F,
                    GL_DEPTH_COMPONENT,
                    GL_FLOAT,
                    4,
                    false,
                )
            } else {
                GlFormatInfo::uncompressed(GL_R32F, GL_RED, GL_FLOAT, 4)
            }
        }
        // D32_FLOAT (40)
        40 => GlFormatInfo::depth(
            GL_DEPTH_COMPONENT32F,
            GL_DEPTH_COMPONENT,
            GL_FLOAT,
            4,
            false,
        ),
        // R32_FLOAT / UINT / SINT (41..=43)
        41 => GlFormatInfo::uncompressed(GL_R32F, GL_RED, GL_FLOAT, 4),
        42 => GlFormatInfo::integer(GL_R32UI, GL_RED_INTEGER, GL_UNSIGNED_INT, 4),
        43 => GlFormatInfo::integer(GL_R32I, GL_RED_INTEGER, GL_INT, 4),
        // R24G8_TYPELESS (44) / D24_UNORM_S8_UINT (45) / R24_UNORM_X8_TYPELESS (46) / X24_TYPELESS_G8_UINT (47)
        44..=47 => GlFormatInfo::depth(
            GL_DEPTH24_STENCIL8,
            GL_DEPTH_STENCIL,
            GL_UNSIGNED_INT_24_8,
            4,
            true,
        ),
        // R8G8 family (48..=52)
        48 | 49 => GlFormatInfo::uncompressed(GL_RG8, GL_RG, GL_UNSIGNED_BYTE, 2),
        50 => GlFormatInfo::integer(GL_RG8UI, GL_RG_INTEGER, GL_UNSIGNED_BYTE, 2),
        51 => GlFormatInfo::uncompressed(GL_RG8_SNORM, GL_RG, GL_BYTE, 2),
        52 => GlFormatInfo::integer(GL_RG8I, GL_RG_INTEGER, GL_BYTE, 2),
        // R16_TYPELESS (53) — depth when DSV-bound, else R16
        53 => {
            if want_depth {
                GlFormatInfo::depth(
                    GL_DEPTH_COMPONENT16,
                    GL_DEPTH_COMPONENT,
                    GL_UNSIGNED_SHORT,
                    2,
                    false,
                )
            } else {
                GlFormatInfo::uncompressed(GL_R16, GL_RED, GL_UNSIGNED_SHORT, 2)
            }
        }
        // R16_FLOAT (54), D16_UNORM (55), R16_UNORM/UINT/SNORM/SINT (56..=59)
        54 => GlFormatInfo::uncompressed(GL_R16F, GL_RED, GL_HALF_FLOAT, 2),
        55 => GlFormatInfo::depth(
            GL_DEPTH_COMPONENT16,
            GL_DEPTH_COMPONENT,
            GL_UNSIGNED_SHORT,
            2,
            false,
        ),
        56 => GlFormatInfo::uncompressed(GL_R16, GL_RED, GL_UNSIGNED_SHORT, 2),
        57 => GlFormatInfo::integer(GL_R16UI, GL_RED_INTEGER, GL_UNSIGNED_SHORT, 2),
        58 => GlFormatInfo::uncompressed(GL_R16_SNORM, GL_RED, GL_SHORT, 2),
        59 => GlFormatInfo::integer(GL_R16I, GL_RED_INTEGER, GL_SHORT, 2),
        // R8 family (60..=65)
        60 | 61 | 65 => GlFormatInfo::uncompressed(GL_R8, GL_RED, GL_UNSIGNED_BYTE, 1),
        62 => GlFormatInfo::integer(GL_R8UI, GL_RED_INTEGER, GL_UNSIGNED_BYTE, 1),
        63 => GlFormatInfo::uncompressed(GL_R8_SNORM, GL_RED, GL_BYTE, 1),
        64 => GlFormatInfo::integer(GL_R8I, GL_RED_INTEGER, GL_BYTE, 1),
        // Block-compressed BC1..BC5 (70..=84)
        70 | 71 => GlFormatInfo::compressed(GL_COMPRESSED_RGBA_S3TC_DXT1_EXT, 8, false),
        72 => GlFormatInfo::compressed(GL_COMPRESSED_SRGB_ALPHA_S3TC_DXT1_EXT, 8, true),
        73 | 74 => GlFormatInfo::compressed(GL_COMPRESSED_RGBA_S3TC_DXT3_EXT, 16, false),
        75 => GlFormatInfo::compressed(GL_COMPRESSED_SRGB_ALPHA_S3TC_DXT3_EXT, 16, true),
        76 | 77 => GlFormatInfo::compressed(GL_COMPRESSED_RGBA_S3TC_DXT5_EXT, 16, false),
        78 => GlFormatInfo::compressed(GL_COMPRESSED_SRGB_ALPHA_S3TC_DXT5_EXT, 16, true),
        79 | 80 => GlFormatInfo::compressed(GL_COMPRESSED_RED_RGTC1, 8, false),
        81 => GlFormatInfo::compressed(GL_COMPRESSED_SIGNED_RED_RGTC1, 8, false),
        82 | 83 => GlFormatInfo::compressed(GL_COMPRESSED_RG_RGTC2, 16, false),
        84 => GlFormatInfo::compressed(GL_COMPRESSED_SIGNED_RG_RGTC2, 16, false),
        // B8G8R8A8 / B8G8R8X8 (87..=93) and R10G10B10_XR_BIAS_A2_UNORM (89)
        87 | 88 | 90 | 92 => GlFormatInfo::uncompressed(GL_RGBA8, GL_BGRA, GL_UNSIGNED_BYTE, 4),
        89 => GlFormatInfo::uncompressed(GL_RGB10_A2, GL_RGBA, GL_UNSIGNED_INT_2_10_10_10_REV, 4),
        91 | 93 => GlFormatInfo::srgb(GL_SRGB8_ALPHA8, GL_BGRA, GL_UNSIGNED_BYTE, 4),
        // Block-compressed BC6H / BC7 (94..=99)
        94 | 95 => GlFormatInfo::compressed(GL_COMPRESSED_RGB_BPTC_UNSIGNED_FLOAT, 16, false),
        96 => GlFormatInfo::compressed(GL_COMPRESSED_RGB_BPTC_SIGNED_FLOAT, 16, false),
        97 | 98 => GlFormatInfo::compressed(GL_COMPRESSED_RGBA_BPTC_UNORM, 16, false),
        99 => GlFormatInfo::compressed(GL_COMPRESSED_SRGB_ALPHA_BPTC_UNORM, 16, true),
        _ => GlFormatInfo::uncompressed(GL_RGBA8, GL_RGBA, GL_UNSIGNED_BYTE, 4),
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
        12 => (4, GL_UNSIGNED_SHORT, false, true), // R16G16B16A16_UINT
        13 => (4, GL_SHORT, true, false),          // R16G16B16A16_SNORM
        14 => (4, GL_SHORT, false, true),          // R16G16B16A16_SINT
        16 => (2, GL_FLOAT, false, false),         // R32G32_FLOAT
        17 => (2, GL_UNSIGNED_INT, false, true),   // R32G32_UINT
        18 => (2, GL_INT, false, true),            // R32G32_SINT
        24 => (4, GL_UNSIGNED_INT_2_10_10_10_REV, true, false), // R10G10B10A2_UNORM
        25 => (4, GL_UNSIGNED_INT_2_10_10_10_REV, false, true), // R10G10B10A2_UINT
        28 | 29 => (4, GL_UNSIGNED_BYTE, true, false), // R8G8B8A8_UNORM(_SRGB)
        30 => (4, GL_UNSIGNED_BYTE, false, true),  // R8G8B8A8_UINT
        31 => (4, GL_BYTE, true, false),           // R8G8B8A8_SNORM
        32 => (4, GL_BYTE, false, true),           // R8G8B8A8_SINT
        34 => (2, GL_HALF_FLOAT, false, false),    // R16G16_FLOAT
        35 => (2, GL_UNSIGNED_SHORT, true, false), // R16G16_UNORM
        36 => (2, GL_UNSIGNED_SHORT, false, true), // R16G16_UINT
        37 => (2, GL_SHORT, true, false),          // R16G16_SNORM
        38 => (2, GL_SHORT, false, true),          // R16G16_SINT
        41 => (1, GL_FLOAT, false, false),         // R32_FLOAT
        42 => (1, GL_UNSIGNED_INT, false, true),   // R32_UINT
        43 => (1, GL_INT, false, true),            // R32_SINT
        49 => (2, GL_UNSIGNED_BYTE, true, false),  // R8G8_UNORM
        50 => (2, GL_UNSIGNED_BYTE, false, true),  // R8G8_UINT
        51 => (2, GL_BYTE, true, false),           // R8G8_SNORM
        52 => (2, GL_BYTE, false, true),           // R8G8_SINT
        54 => (1, GL_HALF_FLOAT, false, false),    // R16_FLOAT
        56 => (1, GL_UNSIGNED_SHORT, true, false), // R16_UNORM
        57 => (1, GL_UNSIGNED_SHORT, false, true), // R16_UINT
        58 => (1, GL_SHORT, true, false),          // R16_SNORM
        59 => (1, GL_SHORT, false, true),          // R16_SINT
        61 => (1, GL_UNSIGNED_BYTE, true, false),  // R8_UNORM
        62 => (1, GL_UNSIGNED_BYTE, false, true),  // R8_UINT
        63 => (1, GL_BYTE, true, false),           // R8_SNORM
        64 => (1, GL_BYTE, false, true),           // R8_SINT
        87 | 91 => (GL_BGRA as i32, GL_UNSIGNED_BYTE, true, false), // B8G8R8A8_UNORM(_SRGB)
        other => {
            eprintln!("[glassbone-d3d11] unhandled vertex DXGI_FORMAT {other}");
            (4, GL_FLOAT, false, false)
        }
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
        16 => GL_SRC1_COLOR,
        17 => GL_ONE_MINUS_SRC1_COLOR,
        18 => GL_SRC1_ALPHA,
        19 => GL_ONE_MINUS_SRC1_ALPHA,
        _ => GL_ONE,
    }
}

const GL_CONSTANT_ALPHA: u32 = 0x8003;
const GL_ONE_MINUS_CONSTANT_ALPHA: u32 = 0x8004;
const GL_SRC1_ALPHA: u32 = 0x8589;
const GL_SRC1_COLOR: u32 = 0x88F9;
const GL_ONE_MINUS_SRC1_COLOR: u32 = 0x88FA;
const GL_ONE_MINUS_SRC1_ALPHA: u32 = 0x88FB;

/// An alpha blend factor for a target whose alpha is stored in the red channel.
fn d3d11_alpha_blend_to_gl_red(b: u32) -> u32 {
    match d3d11_blend_to_gl(b) {
        GL_DST_ALPHA => GL_DST_COLOR,
        GL_ONE_MINUS_DST_ALPHA => GL_ONE_MINUS_DST_COLOR,
        GL_CONSTANT_COLOR => GL_CONSTANT_ALPHA,
        GL_ONE_MINUS_CONSTANT_COLOR => GL_ONE_MINUS_CONSTANT_ALPHA,
        factor => factor,
    }
}

/// What the bound state asks of a pixel shader's outputs beyond the shader itself.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash, Debug)]
struct PixelOutputs {
    /// Targets that keep only alpha (`DXGI_FORMAT_A8_UNORM`, a `GL_R8` texture), one bit each.
    alpha_only: u8,
    /// Output 1 is the second blend source of target 0 (D3D11_BLEND_SRC1_*).
    dual_source: bool,
}

impl PixelOutputs {
    const DXGI_FORMAT_A8_UNORM: u32 = 65;

    fn bound(dev: &D3d11Device, blend: &BlendStateDesc) -> Self {
        let alpha_only = (0..dev.num_rtvs.min(8))
            .filter(|&slot| {
                dev.rtvs.get(&dev.rtv_slots[slot]).is_some_and(|view| {
                    let format = if view.format != 0 {
                        view.format
                    } else {
                        dev.resources.get(&view.res_id).map_or(0, |r| r.format)
                    };
                    format == Self::DXGI_FORMAT_A8_UNORM
                })
            })
            .fold(0, |mask, slot| mask | 1 << slot);
        let rt0 = &blend.rts[0];
        let dual_source = rt0.enable
            && [rt0.src_color, rt0.dst_color, rt0.src_alpha, rt0.dst_alpha]
                .iter()
                .any(|factor| (16..=19).contains(factor));
        Self {
            alpha_only,
            dual_source,
        }
    }

    /// The pixel shader with its outputs routed as this state needs them.
    fn apply(self, glsl: &str) -> String {
        const MAIN: &str = "void main() {";
        let mut src = glsl.to_string();
        if self.dual_source {
            src = src
                .replace(
                    "layout(location = 0) out vec4 o_rt0;",
                    "layout(location = 0, index = 0) out vec4 o_rt0;",
                )
                .replace(
                    "layout(location = 1) out vec4 o_rt1;",
                    "layout(location = 0, index = 1) out vec4 o_rt1;",
                );
        }
        let copies: String = (0..8)
            .filter(|slot| self.alpha_only & 1 << slot != 0)
            .filter(|slot| src.contains(&format!("out vec4 o_rt{slot};")))
            .map(|slot| format!(" o_rt{slot} = vec4(o_rt{slot}.a);"))
            .collect();
        if !copies.is_empty() && src.contains(MAIN) {
            src = src.replacen(MAIN, "void gb_shader_main() {", 1);
            src.push_str(&format!("\n{MAIN} gb_shader_main();{copies} }}\n"));
        }
        src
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

fn d3d11_logic_op_to_gl(op: u32) -> u32 {
    match op {
        0 => 0x1500,  // D3D11_1_DDI_LOGIC_OP_CLEAR -> GL_CLEAR
        1 => 0x150F,  // SET -> GL_SET
        2 => 0x1503,  // COPY -> GL_COPY
        3 => 0x150C,  // COPY_INVERTED -> GL_COPY_INVERTED
        4 => 0x1505,  // NOOP -> GL_NOOP
        5 => 0x150A,  // INVERT -> GL_INVERT
        6 => 0x1501,  // AND -> GL_AND
        7 => 0x150E,  // NAND -> GL_NAND
        8 => 0x1507,  // OR -> GL_OR
        9 => 0x1508,  // NOR -> GL_NOR
        10 => 0x1506, // XOR -> GL_XOR
        11 => 0x1509, // EQUIV -> GL_EQUIV
        12 => 0x1502, // AND_REVERSE -> GL_AND_REVERSE
        13 => 0x1504, // AND_INVERTED -> GL_AND_INVERTED
        14 => 0x150B, // OR_REVERSE -> GL_OR_REVERSE
        15 => 0x150D, // OR_INVERTED -> GL_OR_INVERTED
        _ => 0x1505,  // GL_NOOP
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
struct SubresourceData {
    width: u32,
    height: u32,
    depth: u32,
    row_pitch: u32,
    slice_pitch: u32,
    data: Box<[u8]>,
    dirty_cpu: bool,
    dirty_km: bool,
    gpu_written: bool,
    // Owned by this backing store. Swapchain rotations move it with the pixels.
    km_alloc: u32,
}

#[allow(dead_code)]
struct D3d11Resource {
    dim: u32,
    format: u32,
    width: u32,
    height: u32,
    depth: u32,
    mip_levels: u32,
    array_size: u32,
    sample_count: u32,
    usage: u32,
    bind_flags: u32,
    misc_flags: u32,
    byte_stride: u32,
    subresources: Vec<SubresourceData>,
    gl_buf: u32,
    /// The typed view that reads the buffer itself, and copies for the others
    own_view: Option<BufferView>,
    view_copies: Vec<ViewCopy>,
    gl_tex: u32,
    gl_target: u32,
    gpu_written: bool,
    last_map_read_only: bool,
    hrt_res: usize,
    km_resource: u32,
    km_pitch: u32,
    is_shared: bool,
    opened_shared: bool,
}

impl D3d11Resource {
    fn is_buffer(&self) -> bool {
        self.dim == 1 || self.dim == 6
    }

    fn subresource_index(&self, subres: u32) -> usize {
        if self.subresources.is_empty() {
            0
        } else {
            (subres as usize).min(self.subresources.len() - 1)
        }
    }

    fn split_subresource(&self, subres: u32) -> (u32, u32) {
        let mips = self.mip_levels.max(1);
        let mip = subres % mips;
        let slice = (subres / mips).min(self.array_size.max(1) - 1);
        (mip, slice)
    }

    /// The content of the buffer has changed.
    fn outdate_copies(&mut self) {
        for copy in &mut self.view_copies {
            copy.current = false;
        }
    }

    fn mark_all_gpu_written(&mut self) {
        self.gpu_written = true;
        self.outdate_copies();
        for sr in &mut self.subresources {
            sr.gpu_written = true;
        }
    }

    fn mark_subresource_gpu_written(&mut self, subres: u32) {
        self.gpu_written = true;
        self.outdate_copies();
        let idx = self.subresource_index(subres);
        if let Some(sr) = self.subresources.get_mut(idx) {
            sr.gpu_written = true;
        }
    }
}

#[allow(dead_code)]
#[derive(Clone, Copy)]
struct D3d11View {
    res_id: u64,
    format: u32,
    dim: u32,
    mip_slice: u32,
    mip_levels: u32,
    first_slice: u32,
    num_slices: u32,
    flags: u32,
    tbo_tex: u32,
}

#[derive(Clone, Copy)]
struct D3d11Query {
    query_type: u32,
    gl_query: u32,
    active: bool,
    ended: bool,
    cached_u64: u64,
    end_timestamp_ns: u64,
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
struct RtBlendDesc {
    enable: bool,
    logic_op_enable: bool,
    src_color: u32,
    dst_color: u32,
    op_color: u32,
    src_alpha: u32,
    dst_alpha: u32,
    op_alpha: u32,
    logic_op: u32,
    write_mask: u8,
}

impl Default for RtBlendDesc {
    fn default() -> Self {
        Self {
            enable: false,
            logic_op_enable: false,
            src_color: 2,
            dst_color: 1,
            op_color: 1,
            src_alpha: 2,
            dst_alpha: 1,
            op_alpha: 1,
            logic_op: 4,
            write_mask: 0xF,
        }
    }
}

#[derive(Clone, Copy, Default)]
struct BlendStateDesc {
    alpha_to_coverage: bool,
    independent_blend: bool,
    rts: [RtBlendDesc; 8],
}

fn d3d11_stencil_op_to_gl(op: u32) -> u32 {
    match op {
        1 => 0x1E00, // KEEP
        2 => 0x0000, // ZERO
        3 => 0x1E01, // REPLACE
        4 => 0x1E02, // INCR_SAT -> GL_INCR
        5 => 0x1E03, // DECR_SAT -> GL_DECR
        6 => 0x150A, // INVERT
        7 => 0x8507, // INCR -> GL_INCR_WRAP
        8 => 0x8508, // DECR -> GL_DECR_WRAP
        _ => 0x1E00,
    }
}

#[derive(Clone, Copy)]
struct DepthStencilStateDesc {
    depth_enable: bool,
    depth_write: bool,
    depth_func: u32,
    stencil_enable: bool,
    stencil_read_mask: u8,
    stencil_write_mask: u8,
    front_fail: u32,
    front_depth_fail: u32,
    front_pass: u32,
    front_func: u32,
    back_fail: u32,
    back_depth_fail: u32,
    back_pass: u32,
    back_func: u32,
}

impl Default for DepthStencilStateDesc {
    fn default() -> Self {
        Self {
            depth_enable: true,
            depth_write: true,
            depth_func: 2, // LESS
            stencil_enable: false,
            stencil_read_mask: 0xFF,
            stencil_write_mask: 0xFF,
            front_fail: 1,
            front_depth_fail: 1,
            front_pass: 1,
            front_func: 8, // ALWAYS
            back_fail: 1,
            back_depth_fail: 1,
            back_pass: 1,
            back_func: 8, // ALWAYS
        }
    }
}

#[derive(Clone, Copy)]
struct RasterizerStateDesc {
    fill_mode: u32,
    cull_mode: u32,
    front_ccw: bool,
    depth_bias: i32,
    slope_scaled_depth_bias: f32,
    depth_clip_enable: bool,
    scissor_enable: bool,
}

impl Default for RasterizerStateDesc {
    fn default() -> Self {
        Self {
            fill_mode: 3, // SOLID
            cull_mode: 3, // BACK
            front_ccw: false,
            depth_bias: 0,
            slope_scaled_depth_bias: 0.0,
            depth_clip_enable: true,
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
    queries: HashMap<u64, D3d11Query>,
    programs: HashMap<(u64, u64, PixelOutputs), Option<u32>>,
    start_time: Instant,
    active_occlusion_query: u64,
    predication_skip: bool,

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
    vs_cb_ranges: [(u32, u32); 14],
    ps_cb_ranges: [(u32, u32); 14],
    cs_cb_ranges: [(u32, u32); 14],
    vs_srvs: [u64; 16],
    ps_srvs: [u64; 16],
    cs_srvs: [u64; 16],
    vs_samplers: [u64; 16],
    ps_samplers: [u64; 16],
    cs_samplers: [u64; 16],
    cs_uavs: [u64; 8],
    ps_uavs: [u64; 8],
    rtv_slots: [u64; 8],
    num_rtvs: usize,
    dsv_slot: u64,
    viewports: [(f32, f32, f32, f32, f32, f32); 8],
    num_viewports: usize,
    scissors: [(i32, i32, i32, i32); 8],
    num_scissors: usize,
    blend_id: u64,
    blend_factor: [f32; 4],
    ds_id: u64,
    stencil_ref: u32,
    rast_id: u64,

    // CPU readback for the WDDM allocation.
    readback_buf: Vec<u32>,
    draw_calls: u64,
    clear_calls: u64,
    present_frames: u64,

    callbacks: KmCallbacks,
    km_ctx: usize,
    km_render: KmRenderBuffers,
    presenting: bool,
    iface_major: u32,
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
            queries: HashMap::new(),
            programs: HashMap::new(),
            start_time: Instant::now(),
            active_occlusion_query: 0,
            predication_skip: false,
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
            vs_cb_ranges: [(0, 0); 14],
            ps_cb_ranges: [(0, 0); 14],
            cs_cb_ranges: [(0, 0); 14],
            vs_srvs: [0; 16],
            ps_srvs: [0; 16],
            cs_srvs: [0; 16],
            vs_samplers: [0; 16],
            ps_samplers: [0; 16],
            cs_samplers: [0; 16],
            cs_uavs: [0; 8],
            ps_uavs: [0; 8],
            rtv_slots: [0; 8],
            num_rtvs: 0,
            dsv_slot: 0,
            viewports: [(0.0, 0.0, 1280.0, 720.0, 0.0, 1.0); 8],
            num_viewports: 0,
            scissors: [(0, 0, 1280, 720); 8],
            num_scissors: 0,
            blend_id: 0,
            blend_factor: [1.0; 4],
            ds_id: 0,
            stencil_ref: 0,
            rast_id: 0,
            readback_buf: Vec::new(),
            draw_calls: 0,
            clear_calls: 0,
            present_frames: 0,
            callbacks: KmCallbacks::default(),
            km_ctx: 0,
            km_render: KmRenderBuffers::default(),
            presenting: false,
            iface_major: 11,
        }
    }
}

struct UmdD3d11State {
    adapters: HashMap<usize, usize>,
    devices: HashMap<u64, D3d11Device>,
    gl: Option<Gl11Backend>,
    gl_tried: bool,
    gl_bound_this_call: bool,
}

static UMD_D3D11: Mutex<Option<UmdD3d11State>> = Mutex::new(None);
static NEXT_ID: AtomicU64 = AtomicU64::new(0x5100_0001);

fn alloc_id() -> u64 {
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

fn with_umd11<R>(f: impl FnOnce(&mut UmdD3d11State) -> R) -> R {
    let mut g = UMD_D3D11.lock().unwrap_or_else(|e| e.into_inner());
    let st = g.get_or_insert_with(|| UmdD3d11State {
        adapters: HashMap::new(),
        devices: HashMap::new(),
        gl: None,
        gl_tried: false,
        gl_bound_this_call: false,
    });
    let res = f(st);
    if st.gl_bound_this_call {
        st.gl_bound_this_call = false;
        if let Some(gl) = st.gl.as_ref() {
            gl.release_current();
        }
    }
    res
}

fn ensure_gl(st: &mut UmdD3d11State) -> Option<&Gl11Backend> {
    if !st.gl_tried {
        st.gl_tried = true;
        st.gl = Gl11Backend::init();
        if st.gl.is_some() {
            st.gl_bound_this_call = true;
        }
        return st.gl.as_ref();
    }
    if let Some(gl) = st.gl.as_ref() {
        if !st.gl_bound_this_call {
            if !gl.ensure_current() {
                return None;
            }
            st.gl_bound_this_call = true;
        }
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

fn upload_subresource_to_gl(
    gl: &Gl11Backend,
    res: &D3d11Resource,
    fi: GlFormatInfo,
    sub_idx: usize,
    allocate: bool,
) {
    let Some(sr) = res.subresources.get(sub_idx) else {
        return;
    };
    let (mip, slice) = res.split_subresource(sub_idx as u32);
    let w = sr.width.max(1) as i32;
    let h = sr.height.max(1) as i32;
    let d = sr.depth.max(1) as i32;
    let data_ptr = if sr.data.is_empty() {
        ptr::null()
    } else {
        sr.data.as_ptr() as *const c_void
    };
    let img_sz = sr.data.len() as i32;
    unsafe {
        (gl.pixel_store_i)(GL_UNPACK_ALIGNMENT, 1);
        (gl.pixel_store_i)(GL_UNPACK_ROW_LENGTH, 0);
        match res.gl_target {
            GL_TEXTURE_1D => {
                if allocate {
                    (gl.tex_image_1d)(
                        GL_TEXTURE_1D,
                        mip as i32,
                        fi.internal as i32,
                        w,
                        0,
                        fi.format,
                        fi.ty,
                        data_ptr,
                    );
                } else if !data_ptr.is_null() {
                    (gl.tex_sub_image_1d)(
                        GL_TEXTURE_1D,
                        mip as i32,
                        0,
                        w,
                        fi.format,
                        fi.ty,
                        data_ptr,
                    );
                }
            }
            GL_TEXTURE_1D_ARRAY => {
                if !data_ptr.is_null() {
                    (gl.tex_sub_image_2d)(
                        GL_TEXTURE_1D_ARRAY,
                        mip as i32,
                        0,
                        slice as i32,
                        w,
                        1,
                        fi.format,
                        fi.ty,
                        data_ptr,
                    );
                }
            }
            GL_TEXTURE_CUBE_MAP => {
                let face = GL_TEXTURE_CUBE_MAP_POSITIVE_X + (slice % 6);
                if fi.is_compressed {
                    if allocate {
                        (gl.compressed_tex_image_2d)(
                            face,
                            mip as i32,
                            fi.internal,
                            w,
                            h,
                            0,
                            img_sz,
                            data_ptr,
                        );
                    } else if !data_ptr.is_null() {
                        (gl.compressed_tex_sub_image_2d)(
                            face,
                            mip as i32,
                            0,
                            0,
                            w,
                            h,
                            fi.internal,
                            img_sz,
                            data_ptr,
                        );
                    }
                } else if allocate {
                    (gl.tex_image_2d)(
                        face,
                        mip as i32,
                        fi.internal as i32,
                        w,
                        h,
                        0,
                        fi.format,
                        fi.ty,
                        data_ptr,
                    );
                } else if !data_ptr.is_null() {
                    (gl.tex_sub_image_2d)(face, mip as i32, 0, 0, w, h, fi.format, fi.ty, data_ptr);
                }
            }
            GL_TEXTURE_2D_ARRAY | GL_TEXTURE_CUBE_MAP_ARRAY => {
                if !data_ptr.is_null() {
                    if fi.is_compressed {
                        (gl.compressed_tex_sub_image_3d)(
                            res.gl_target,
                            mip as i32,
                            0,
                            0,
                            slice as i32,
                            w,
                            h,
                            1,
                            fi.internal,
                            img_sz,
                            data_ptr,
                        );
                    } else {
                        (gl.tex_sub_image_3d)(
                            res.gl_target,
                            mip as i32,
                            0,
                            0,
                            slice as i32,
                            w,
                            h,
                            1,
                            fi.format,
                            fi.ty,
                            data_ptr,
                        );
                    }
                }
            }
            GL_TEXTURE_2D_MULTISAMPLE | GL_TEXTURE_2D_MULTISAMPLE_ARRAY => {}
            GL_TEXTURE_3D => {
                if fi.is_compressed {
                    if allocate {
                        (gl.compressed_tex_image_3d)(
                            GL_TEXTURE_3D,
                            mip as i32,
                            fi.internal,
                            w,
                            h,
                            d,
                            0,
                            img_sz,
                            data_ptr,
                        );
                    } else if !data_ptr.is_null() {
                        (gl.compressed_tex_sub_image_3d)(
                            GL_TEXTURE_3D,
                            mip as i32,
                            0,
                            0,
                            0,
                            w,
                            h,
                            d,
                            fi.internal,
                            img_sz,
                            data_ptr,
                        );
                    }
                } else if allocate {
                    (gl.tex_image_3d)(
                        GL_TEXTURE_3D,
                        mip as i32,
                        fi.internal as i32,
                        w,
                        h,
                        d,
                        0,
                        fi.format,
                        fi.ty,
                        data_ptr,
                    );
                } else if !data_ptr.is_null() {
                    (gl.tex_sub_image_3d)(
                        GL_TEXTURE_3D,
                        mip as i32,
                        0,
                        0,
                        0,
                        w,
                        h,
                        d,
                        fi.format,
                        fi.ty,
                        data_ptr,
                    );
                }
            }
            _ => {
                if fi.is_compressed {
                    if allocate {
                        (gl.compressed_tex_image_2d)(
                            GL_TEXTURE_2D,
                            mip as i32,
                            fi.internal,
                            w,
                            h,
                            0,
                            img_sz,
                            data_ptr,
                        );
                    } else if !data_ptr.is_null() {
                        (gl.compressed_tex_sub_image_2d)(
                            GL_TEXTURE_2D,
                            mip as i32,
                            0,
                            0,
                            w,
                            h,
                            fi.internal,
                            img_sz,
                            data_ptr,
                        );
                    }
                } else if allocate {
                    (gl.tex_image_2d)(
                        GL_TEXTURE_2D,
                        mip as i32,
                        fi.internal as i32,
                        w,
                        h,
                        0,
                        fi.format,
                        fi.ty,
                        data_ptr,
                    );
                } else if !data_ptr.is_null() {
                    (gl.tex_sub_image_2d)(
                        GL_TEXTURE_2D,
                        mip as i32,
                        0,
                        0,
                        w,
                        h,
                        fi.format,
                        fi.ty,
                        data_ptr,
                    );
                }
            }
        }
    }
}

/// The first texture unit behind those of the shader stages (compute shares those of pixels)
const UPLOAD_TEX_UNIT: u32 = VS_TEX_UNIT_BASE + 16;

fn sync_resource_to_gl(gl: &Gl11Backend, res: &mut D3d11Resource) {
    if res.is_buffer() {
        let Some(sr) = res.subresources.first_mut() else {
            return;
        };
        if res.gl_buf == 0 {
            unsafe { (gl.gen_buffers)(1, &mut res.gl_buf) };
            sr.dirty_cpu = true;
        }
        if sr.dirty_cpu {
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
                    sr.data.len() as isize,
                    sr.data.as_ptr() as *const c_void,
                    GL_DYNAMIC_DRAW,
                );
            }
            sr.dirty_cpu = false;
            res.outdate_copies();
        }
    } else {
        let fi = dxgi_format_to_gl(res.format, res.bind_flags);
        // An upload binds the texture. On the active unit that would replace what a draw call in
        // preparation has bound there for its previous slot.
        unsafe { (gl.active_texture)(GL_TEXTURE0 + UPLOAD_TEX_UNIT) };
        if res.gl_tex == 0 {
            let is_msaa = res.sample_count > 1 && res.dim == 3;
            let target = match res.dim {
                2 if res.array_size > 1 => GL_TEXTURE_1D_ARRAY,
                2 => GL_TEXTURE_1D,
                4 => GL_TEXTURE_3D,
                5 if res.array_size > 6 => GL_TEXTURE_CUBE_MAP_ARRAY,
                5 => GL_TEXTURE_CUBE_MAP,
                3 if is_msaa && res.array_size > 1 => GL_TEXTURE_2D_MULTISAMPLE_ARRAY,
                3 if is_msaa => GL_TEXTURE_2D_MULTISAMPLE,
                3 if res.array_size > 1 => GL_TEXTURE_2D_ARRAY,
                _ => GL_TEXTURE_2D,
            };
            res.gl_target = target;
            let mips = if is_msaa { 1 } else { res.mip_levels.max(1) };
            unsafe {
                (gl.gen_textures)(1, &mut res.gl_tex);
                (gl.bind_texture)(target, res.gl_tex);
                if !is_msaa {
                    (gl.tex_param_i)(target, GL_TEXTURE_BASE_LEVEL, 0);
                    (gl.tex_param_i)(target, GL_TEXTURE_MAX_LEVEL, (mips - 1) as i32);
                    let default_filter = if fi.is_integer { GL_NEAREST } else { GL_LINEAR };
                    (gl.tex_param_i)(target, GL_TEXTURE_MIN_FILTER, default_filter);
                    (gl.tex_param_i)(target, GL_TEXTURE_MAG_FILTER, default_filter);
                }
                // D3D11 channel swizzle semantics for alpha-only and X-channel formats:
                // - DXGI_FORMAT_A8_UNORM (65): samples as (0, 0, 0, A) from our GL_R8 store
                // - DXGI_FORMAT_B8G8R8X8_* (88/92/93): alpha channel always reads 1.0
                if res.format == 65 {
                    (gl.tex_param_i)(target, 0x8E42, 0); // GL_TEXTURE_SWIZZLE_R = GL_ZERO
                    (gl.tex_param_i)(target, 0x8E43, 0); // GL_TEXTURE_SWIZZLE_G = GL_ZERO
                    (gl.tex_param_i)(target, 0x8E44, 0); // GL_TEXTURE_SWIZZLE_B = GL_ZERO
                    (gl.tex_param_i)(target, 0x8E45, GL_RED as i32); // GL_TEXTURE_SWIZZLE_A = GL_RED
                } else if matches!(res.format, 88 | 92 | 93) {
                    (gl.tex_param_i)(target, 0x8E45, 1); // GL_TEXTURE_SWIZZLE_A = GL_ONE
                }
                if target == GL_TEXTURE_2D_MULTISAMPLE {
                    let samples = res.sample_count.clamp(2, 8) as i32;
                    (gl.tex_image_2d_ms)(
                        GL_TEXTURE_2D_MULTISAMPLE,
                        samples,
                        fi.internal,
                        res.width.max(1) as i32,
                        res.height.max(1) as i32,
                        1,
                    );
                } else if target == GL_TEXTURE_2D_MULTISAMPLE_ARRAY {
                    let samples = res.sample_count.clamp(2, 8) as i32;
                    (gl.tex_image_3d_ms)(
                        GL_TEXTURE_2D_MULTISAMPLE_ARRAY,
                        samples,
                        fi.internal,
                        res.width.max(1) as i32,
                        res.height.max(1) as i32,
                        res.array_size.max(1) as i32,
                        1,
                    );
                } else if target == GL_TEXTURE_1D_ARRAY {
                    let slices = res.array_size.max(1) as i32;
                    for mip in 0..mips {
                        let mw = (res.width >> mip).max(1) as i32;
                        (gl.tex_image_2d)(
                            GL_TEXTURE_1D_ARRAY,
                            mip as i32,
                            fi.internal as i32,
                            mw,
                            slices,
                            0,
                            fi.format,
                            fi.ty,
                            ptr::null(),
                        );
                    }
                } else if target == GL_TEXTURE_2D_ARRAY || target == GL_TEXTURE_CUBE_MAP_ARRAY {
                    let slices = res.array_size.max(1) as i32;
                    for mip in 0..mips {
                        let mw = (res.width >> mip).max(1);
                        let mh = (res.height >> mip).max(1);
                        if fi.is_compressed {
                            let (_, slice_sz, _) = fi.subresource_layout(mw, mh, 1);
                            let total_sz = (slice_sz as i32).saturating_mul(slices);
                            (gl.compressed_tex_image_3d)(
                                target,
                                mip as i32,
                                fi.internal,
                                mw as i32,
                                mh as i32,
                                slices,
                                0,
                                total_sz,
                                ptr::null(),
                            );
                        } else {
                            (gl.tex_image_3d)(
                                target,
                                mip as i32,
                                fi.internal as i32,
                                mw as i32,
                                mh as i32,
                                slices,
                                0,
                                fi.format,
                                fi.ty,
                                ptr::null(),
                            );
                        }
                    }
                }
            }
            if !is_msaa {
                let preallocated = matches!(
                    target,
                    GL_TEXTURE_1D_ARRAY | GL_TEXTURE_2D_ARRAY | GL_TEXTURE_CUBE_MAP_ARRAY
                );
                for i in 0..res.subresources.len() {
                    upload_subresource_to_gl(gl, res, fi, i, !preallocated);
                }
            }
            for sr in &mut res.subresources {
                sr.dirty_cpu = false;
            }
        } else if res.subresources.iter().any(|sr| sr.dirty_cpu) {
            if !matches!(
                res.gl_target,
                GL_TEXTURE_2D_MULTISAMPLE | GL_TEXTURE_2D_MULTISAMPLE_ARRAY
            ) {
                unsafe { (gl.bind_texture)(res.gl_target, res.gl_tex) };
                for i in 0..res.subresources.len() {
                    if res.subresources[i].dirty_cpu {
                        upload_subresource_to_gl(gl, res, fi, i, false);
                    }
                }
            }
            for sr in &mut res.subresources {
                sr.dirty_cpu = false;
            }
        }
    }
}

fn readback_resource_from_gl(gl: &Gl11Backend, res: &mut D3d11Resource, sub_idx: usize) {
    let sub_written = res
        .subresources
        .get(sub_idx)
        .map(|s| s.gpu_written)
        .unwrap_or(false);
    if !res.gpu_written && !sub_written {
        return;
    }
    if res.is_buffer() {
        if res.gl_buf != 0
            && let Some(sr) = res.subresources.first_mut()
            && !sr.data.is_empty()
        {
            unsafe {
                (gl.bind_buffer)(GL_COPY_READ_BUFFER, res.gl_buf);
                (gl.get_buffer_sub_data)(
                    GL_COPY_READ_BUFFER,
                    0,
                    sr.data.len() as isize,
                    sr.data.as_mut_ptr() as *mut c_void,
                );
            }
            sr.gpu_written = false;
        }
        res.gpu_written = false;
        return;
    }
    if res.gl_tex == 0
        || matches!(
            res.gl_target,
            GL_TEXTURE_2D_MULTISAMPLE | GL_TEXTURE_2D_MULTISAMPLE_ARRAY
        )
    {
        return;
    }
    let fi = dxgi_format_to_gl(res.format, res.bind_flags);
    if fi.is_compressed || (fi.is_depth && fi.has_stencil) {
        return;
    }
    let (mip, slice) = res.split_subresource(sub_idx as u32);
    let Some(sr) = res.subresources.get_mut(sub_idx) else {
        return;
    };
    let needed = (sr.row_pitch as usize).saturating_mul(sr.height.max(1) as usize);
    if sr.data.len() < needed {
        return;
    }
    let att = if fi.is_depth {
        GL_DEPTH_ATTACHMENT
    } else {
        GL_COLOR_ATTACHMENT0
    };
    bind_side_fbo(gl, GL_READ_FRAMEBUFFER, fi.is_depth);
    unsafe {
        if matches!(
            res.gl_target,
            GL_TEXTURE_1D_ARRAY | GL_TEXTURE_2D_ARRAY | GL_TEXTURE_3D | GL_TEXTURE_CUBE_MAP_ARRAY
        ) {
            (gl.fbo_tex_layer)(
                GL_READ_FRAMEBUFFER,
                att,
                res.gl_tex,
                mip as i32,
                slice as i32,
            );
        } else {
            let tex_target = if res.gl_target == GL_TEXTURE_CUBE_MAP {
                GL_TEXTURE_CUBE_MAP_POSITIVE_X + (slice % 6)
            } else {
                GL_TEXTURE_2D
            };
            (gl.fbo_tex_2d)(GL_READ_FRAMEBUFFER, att, tex_target, res.gl_tex, mip as i32);
        }
        (gl.pixel_store_i)(GL_PACK_ALIGNMENT, 1);
        (gl.read_pixels)(
            0,
            0,
            sr.width.max(1) as i32,
            sr.height.max(1) as i32,
            fi.format,
            fi.ty,
            sr.data.as_mut_ptr() as *mut c_void,
        );
    }
    sr.gpu_written = false;
    res.gpu_written = res.subresources.iter().any(|s| s.gpu_written);
}

/// A framebuffer without attachments that would not fit, for one clear or copy
fn bind_side_fbo(gl: &Gl11Backend, target: u32, depth: bool) {
    let fbo = gl.side_fbos[usize::from(depth)][usize::from(target != GL_READ_FRAMEBUFFER)];
    unsafe {
        (gl.bind_fbo)(target, fbo);
        if depth {
            // The last one may have had a stencil, and this one has none.
            (gl.fbo_tex_2d)(target, GL_DEPTH_STENCIL_ATTACHMENT, GL_TEXTURE_2D, 0, 0);
        }
    }
}

fn attach_fbo_view_slice(
    gl: &Gl11Backend,
    fbo_target: u32,
    attachment: u32,
    res: &D3d11Resource,
    mip_slice: u32,
    slice: u32,
) {
    unsafe {
        if matches!(
            res.gl_target,
            GL_TEXTURE_1D_ARRAY
                | GL_TEXTURE_2D_ARRAY
                | GL_TEXTURE_3D
                | GL_TEXTURE_CUBE_MAP_ARRAY
                | GL_TEXTURE_2D_MULTISAMPLE_ARRAY
        ) {
            (gl.fbo_tex_layer)(
                fbo_target,
                attachment,
                res.gl_tex,
                mip_slice as i32,
                slice as i32,
            );
        } else if res.gl_target == GL_TEXTURE_CUBE_MAP {
            (gl.fbo_tex_2d)(
                fbo_target,
                attachment,
                GL_TEXTURE_CUBE_MAP_POSITIVE_X + (slice % 6),
                res.gl_tex,
                mip_slice as i32,
            );
        } else if res.gl_target == GL_TEXTURE_2D_MULTISAMPLE {
            (gl.fbo_tex_2d)(
                fbo_target,
                attachment,
                GL_TEXTURE_2D_MULTISAMPLE,
                res.gl_tex,
                0,
            );
        } else {
            (gl.fbo_tex_2d)(
                fbo_target,
                attachment,
                GL_TEXTURE_2D,
                res.gl_tex,
                mip_slice as i32,
            );
        }
    }
}

fn attach_fbo_view(
    gl: &Gl11Backend,
    fbo_target: u32,
    attachment: u32,
    res: &D3d11Resource,
    view: D3d11View,
) {
    attach_fbo_view_slice(
        gl,
        fbo_target,
        attachment,
        res,
        view.mip_slice,
        view.first_slice,
    );
}

fn bind_render_targets(gl: &Gl11Backend, dev: &mut D3d11Device) -> (u32, u32) {
    let mut rt_w = 1280u32;
    let mut rt_h = 720u32;
    let mut have_size = false;
    let mut any_srgb = false;
    let mut draw_bufs = [GL_NONE; 8];
    let num_slots = dev.num_rtvs.min(8);

    unsafe { (gl.bind_fbo)(GL_FRAMEBUFFER, gl.work_fbo) };
    for (i, draw_buf) in draw_bufs.iter_mut().enumerate() {
        let rtv_id = if i < num_slots { dev.rtv_slots[i] } else { 0 };
        let view_opt = dev.rtvs.get(&rtv_id).copied();
        if let Some(view) = view_opt
            && view.res_id != 0
            && let Some(res) = dev.resources.get_mut(&view.res_id)
        {
            sync_resource_to_gl(gl, res);
            res.mark_all_gpu_written();
            let eff_fmt = if view.format != 0 {
                view.format
            } else {
                res.format
            };
            if dxgi_format_to_gl(eff_fmt, res.bind_flags).is_srgb {
                any_srgb = true;
            }
            if !have_size {
                rt_w = (res.width >> view.mip_slice).max(1);
                rt_h = (res.height >> view.mip_slice).max(1);
                have_size = true;
            }
            attach_fbo_view(
                gl,
                GL_FRAMEBUFFER,
                GL_COLOR_ATTACHMENT0 + i as u32,
                res,
                view,
            );
            *draw_buf = GL_COLOR_ATTACHMENT0 + i as u32;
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
        res.gpu_written = true;
        if !have_size {
            rt_w = (res.width >> view.mip_slice).max(1);
            rt_h = (res.height >> view.mip_slice).max(1);
        }
        let fi = dxgi_format_to_gl(
            if view.format != 0 {
                view.format
            } else {
                res.format
            },
            res.bind_flags | 0x40,
        );
        let att = if fi.has_stencil {
            GL_DEPTH_STENCIL_ATTACHMENT
        } else {
            // The stencil of the last one does not belong to it.
            unsafe { (gl.fbo_tex_2d)(GL_FRAMEBUFFER, GL_STENCIL_ATTACHMENT, GL_TEXTURE_2D, 0, 0) };
            GL_DEPTH_ATTACHMENT
        };
        attach_fbo_view(gl, GL_FRAMEBUFFER, att, res, view);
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

    unsafe {
        if any_srgb {
            (gl.enable)(GL_FRAMEBUFFER_SRGB);
        } else {
            (gl.disable)(GL_FRAMEBUFFER_SRGB);
        }
        if num_slots > 0 {
            (gl.draw_buffers)(num_slots as i32, draw_bufs.as_ptr());
        } else {
            let none = GL_NONE;
            (gl.draw_buffers)(1, &none);
        }
    }
    (rt_w, rt_h)
}

/// How a typed view reads a buffer: format, first byte, length
type BufferView = (u32, isize, isize);

/// The copy of a buffer that one of its views reads
struct ViewCopy {
    view: BufferView,
    gl_buf: u32,
    current: bool,
}

/// More different views of one buffer than this are not kept.
const VIEW_COPIES: usize = 8;

/// The buffer to use for this view. OpenGL allows any number of views of one buffer, but virgl keeps
/// only the last one for each buffer, and all others read with that one's format. Direct2D reads the
/// points of a shape, the indices into them and the pixels of glyphs from the same buffer. So a buffer
/// serves the first view that is used, and every other one gets a copy of its own.
fn buffer_for_view(gl: &Gl11Backend, res: &mut D3d11Resource, view: BufferView) -> u32 {
    if *res.own_view.get_or_insert(view) == view {
        return res.gl_buf;
    }
    let size = res.subresources.first().map_or(0, |s| s.data.len()) as isize;
    let found = res.view_copies.iter().position(|c| c.view == view);
    let n = found.unwrap_or_else(|| {
        if res.view_copies.len() == VIEW_COPIES {
            let oldest = res.view_copies.remove(0);
            unsafe { (gl.delete_buffers)(1, &oldest.gl_buf) };
        }
        let mut gl_buf = 0;
        unsafe {
            (gl.gen_buffers)(1, &mut gl_buf);
            (gl.bind_buffer)(GL_COPY_WRITE_BUFFER, gl_buf);
            (gl.buffer_data)(GL_COPY_WRITE_BUFFER, size, ptr::null(), GL_DYNAMIC_DRAW);
        }
        res.view_copies.push(ViewCopy {
            view,
            gl_buf,
            current: false,
        });
        res.view_copies.len() - 1
    });
    let copy = &mut res.view_copies[n];
    if !copy.current || res.gpu_written {
        unsafe {
            (gl.bind_buffer)(GL_COPY_READ_BUFFER, res.gl_buf);
            (gl.bind_buffer)(GL_COPY_WRITE_BUFFER, copy.gl_buf);
            (gl.copy_buffer_sub_data)(GL_COPY_READ_BUFFER, GL_COPY_WRITE_BUFFER, 0, 0, size);
        }
        copy.current = true;
    }
    copy.gl_buf
}

#[allow(clippy::too_many_arguments)]
fn bind_srv_slot(
    gl: &Gl11Backend,
    dev: &mut D3d11Device,
    srv_id: u64,
    shader_id: u64,
    stage_samplers: [u64; 16],
    slot: usize,
    tex_unit: u32,
    ssbo_binding: u32,
) {
    if srv_id == 0 {
        return;
    }
    // A program leaves views bound that the present shader does not read.
    let is_read = |s: &D3d11Shader| {
        let mut slots = s.compiled.resources.iter().map(|r| r.slot);
        slots.any(|n| n == slot as u32)
    };
    if !dev.shaders.get(&shader_id).is_none_or(is_read) {
        return;
    }
    let Some(mut view) = dev.srvs.get(&srv_id).copied() else {
        return;
    };
    let Some(res) = dev.resources.get_mut(&view.res_id) else {
        return;
    };
    sync_resource_to_gl(gl, res);
    if res.is_buffer() {
        let is_raw = (view.flags & 1) != 0;
        let is_typed = view.format != 0 && !is_raw;
        let fi = if is_typed {
            dxgi_format_to_gl(view.format, 0)
        } else {
            GlFormatInfo::uncompressed(GL_R32UI, GL_RED_INTEGER, GL_UNSIGNED_INT, 4)
        };
        let elem_stride = if is_typed {
            fi.bpp.max(1) as isize
        } else {
            res.byte_stride.max(4) as isize
        };
        let off = (view.first_slice as isize).saturating_mul(elem_stride);
        let total_len = res.subresources.first().map(|s| s.data.len()).unwrap_or(0) as isize;
        let range_len = if view.num_slices > 0 {
            (view.num_slices as isize)
                .saturating_mul(elem_stride)
                .min(total_len.saturating_sub(off))
        } else {
            total_len.saturating_sub(off)
        };
        let gl_buf = res.gl_buf;
        unsafe {
            if off > 0 && range_len > 0 {
                (gl.bind_buffer_range)(
                    GL_SHADER_STORAGE_BUFFER,
                    ssbo_binding,
                    gl_buf,
                    off,
                    range_len,
                );
            } else {
                (gl.bind_buffer_base)(GL_SHADER_STORAGE_BUFFER, ssbo_binding, gl_buf);
            }
            if is_typed && gl_buf != 0 {
                if view.tbo_tex == 0 {
                    (gl.gen_textures)(1, &mut view.tbo_tex);
                    if let Some(v_mut) = dev.srvs.get_mut(&srv_id) {
                        v_mut.tbo_tex = view.tbo_tex;
                    }
                }
                let gl_buf = buffer_for_view(gl, res, (fi.internal, off, range_len));
                (gl.active_texture)(GL_TEXTURE0 + tex_unit);
                (gl.bind_texture)(GL_TEXTURE_BUFFER, view.tbo_tex);
                if off > 0
                    && range_len > 0
                    && let Some(tbr) = gl.tex_buffer_range
                {
                    tbr(GL_TEXTURE_BUFFER, fi.internal, gl_buf, off, range_len);
                } else {
                    (gl.tex_buffer)(GL_TEXTURE_BUFFER, fi.internal, gl_buf);
                }
                (gl.bind_sampler)(tex_unit, 0);
            }
        }
    } else {
        let gl_target = res.gl_target;
        let gl_tex = res.gl_tex;
        let samp_slot = dev
            .shaders
            .get(&shader_id)
            .and_then(|s| s.compiled.tex_samplers.get(&(slot as u32)).copied())
            .map(|s| (s as usize).min(15))
            .unwrap_or(slot);
        unsafe {
            (gl.active_texture)(GL_TEXTURE0 + tex_unit);
            (gl.bind_texture)(gl_target, gl_tex);
            let gl_samp = if matches!(
                gl_target,
                GL_TEXTURE_2D_MULTISAMPLE | GL_TEXTURE_2D_MULTISAMPLE_ARRAY
            ) {
                0
            } else {
                dev.samplers
                    .get(&stage_samplers[samp_slot])
                    .copied()
                    .unwrap_or(0)
            };
            (gl.bind_sampler)(tex_unit, gl_samp);
        }
    }
}

fn bind_uav_slot(gl: &Gl11Backend, dev: &mut D3d11Device, uav_id: u64, slot: u32) {
    if uav_id == 0 {
        return;
    }
    let Some(mut view) = dev.uavs.get(&uav_id).copied() else {
        return;
    };
    let Some(res) = dev.resources.get_mut(&view.res_id) else {
        return;
    };
    sync_resource_to_gl(gl, res);
    res.mark_all_gpu_written();
    if res.is_buffer() {
        let is_raw = (view.flags & 1) != 0;
        let is_typed = view.format != 0 && !is_raw;
        let fi = if is_typed {
            dxgi_format_to_gl(view.format, 0)
        } else {
            GlFormatInfo::uncompressed(GL_R32UI, GL_RED_INTEGER, GL_UNSIGNED_INT, 4)
        };
        let elem_stride = if is_typed {
            fi.bpp.max(1) as isize
        } else {
            res.byte_stride.max(4) as isize
        };
        let off = (view.first_slice as isize).saturating_mul(elem_stride);
        let total_len = res.subresources.first().map(|s| s.data.len()).unwrap_or(0) as isize;
        let range_len = if view.num_slices > 0 {
            (view.num_slices as isize)
                .saturating_mul(elem_stride)
                .min(total_len.saturating_sub(off))
        } else {
            total_len.saturating_sub(off)
        };
        let gl_buf = res.gl_buf;
        unsafe {
            if off > 0 && range_len > 0 {
                (gl.bind_buffer_range)(GL_SHADER_STORAGE_BUFFER, slot, gl_buf, off, range_len);
            } else {
                (gl.bind_buffer_base)(GL_SHADER_STORAGE_BUFFER, slot, gl_buf);
            }
            if is_typed && gl_buf != 0 {
                if view.tbo_tex == 0 {
                    (gl.gen_textures)(1, &mut view.tbo_tex);
                    if let Some(v_mut) = dev.uavs.get_mut(&uav_id) {
                        v_mut.tbo_tex = view.tbo_tex;
                    }
                }
                (gl.bind_texture)(GL_TEXTURE_BUFFER, view.tbo_tex);
                if off > 0
                    && range_len > 0
                    && let Some(tbr) = gl.tex_buffer_range
                {
                    tbr(GL_TEXTURE_BUFFER, fi.internal, gl_buf, off, range_len);
                } else {
                    (gl.tex_buffer)(GL_TEXTURE_BUFFER, fi.internal, gl_buf);
                }
                (gl.bind_image_texture)(slot, view.tbo_tex, 0, 0, 0, GL_READ_WRITE, fi.internal);
            }
        }
    } else {
        let fi = dxgi_format_to_gl(
            if view.format != 0 {
                view.format
            } else {
                res.format
            },
            res.bind_flags,
        );
        let is_layered_target = matches!(
            res.gl_target,
            GL_TEXTURE_1D_ARRAY
                | GL_TEXTURE_2D_ARRAY
                | GL_TEXTURE_3D
                | GL_TEXTURE_CUBE_MAP
                | GL_TEXTURE_CUBE_MAP_ARRAY
        );
        let (layered, layer) = if is_layered_target && view.num_slices == 1 && view.first_slice > 0
        {
            (0u8, view.first_slice as i32)
        } else if is_layered_target {
            (1u8, 0i32)
        } else {
            (0u8, 0i32)
        };
        unsafe {
            (gl.bind_image_texture)(
                slot,
                res.gl_tex,
                view.mip_slice as i32,
                layered,
                layer,
                GL_READ_WRITE,
                fi.internal,
            );
        }
    }
}

fn trace_d3d11_frame_target() -> u64 {
    static TARGET: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *TARGET.get_or_init(|| {
        std::env::var("GLASSBONE_TRACE_D3D11_FRAME")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0)
    })
}

fn prepare_draw_pipeline(gl: &Gl11Backend, dev: &mut D3d11Device) -> Option<u32> {
    if dev.predication_skip {
        return None;
    }
    let (rt_w, rt_h) = bind_render_targets(gl, dev);
    let trace_frame = trace_d3d11_frame_target();
    if trace_frame != 0 && dev.present_frames == trace_frame {
        let rt0_info = if dev.num_rtvs > 0 && dev.rtv_slots[0] != 0 {
            dev.rtvs.get(&dev.rtv_slots[0]).and_then(|v| {
                dev.resources
                    .get(&v.res_id)
                    .map(|r| (v.res_id, r.width, r.height, v.format, r.format))
            })
        } else {
            None
        };
        let ds_en = dev
            .ds_states
            .get(&dev.ds_id)
            .map(|d| (d.depth_enable, d.depth_write, d.depth_func))
            .unwrap_or((false, false, 0));
        let bl_en = dev
            .blends
            .get(&dev.blend_id)
            .map(|b| (b.rts[0].enable, b.rts[0].src_color, b.rts[0].dst_color))
            .unwrap_or((false, 0, 0));
        eprintln!(
            "[glassbone-d3d11-f{}] DRAW nrt={} rt0={:?} dsv={} vs=0x{:x} ps=0x{:x} rt={}x{} ds={:?} bl={:?}",
            trace_frame,
            dev.num_rtvs,
            rt0_info,
            dev.dsv_slot != 0,
            dev.vs_id,
            dev.ps_id,
            rt_w,
            rt_h,
            ds_en,
            bl_en
        );
    }

    // Viewport & Scissor (D3D11 top-left origin: VS negates gl_Position.y so FBO row 0 == top)
    if dev.num_viewports > 0 {
        let (vx, vy, vw, vh, min_d, max_d) = dev.viewports[0];
        unsafe {
            (gl.viewport)(
                vx.round() as i32,
                vy.round() as i32,
                vw.round().max(1.0) as i32,
                vh.round().max(1.0) as i32,
            );
            (gl.depth_range_f)(min_d.clamp(0.0, 1.0), max_d.clamp(0.0, 1.0));
        }
    } else {
        unsafe {
            (gl.viewport)(0, 0, rt_w as i32, rt_h as i32);
            (gl.depth_range_f)(0.0, 1.0);
        }
    }

    // Rasterizer state (negating gl_Position.y flips screen-space winding: D3D11 CW -> GL_CCW)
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
        (gl.front_face)(if rast.front_ccw { GL_CW } else { GL_CCW });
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
        if rast.depth_bias != 0 || rast.slope_scaled_depth_bias != 0.0 {
            (gl.enable)(GL_POLYGON_OFFSET_FILL);
            (gl.polygon_offset)(rast.slope_scaled_depth_bias, rast.depth_bias as f32);
        } else {
            (gl.disable)(GL_POLYGON_OFFSET_FILL);
        }
        if rast.depth_clip_enable {
            (gl.disable)(GL_DEPTH_CLAMP);
        } else {
            (gl.enable)(GL_DEPTH_CLAMP);
        }
        if rast.scissor_enable && dev.num_scissors > 0 {
            let (l, t, r, b) = dev.scissors[0];
            (gl.enable)(GL_SCISSOR_TEST);
            (gl.scissor)(l, t, (r - l).max(0), (b - t).max(0));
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
            let sref = dev.stencil_ref as i32;
            let rmask = ds.stencil_read_mask as u32;
            (gl.stencil_func_sep)(GL_FRONT, d3d11_cmp_to_gl(ds.front_func), sref, rmask);
            (gl.stencil_func_sep)(GL_BACK, d3d11_cmp_to_gl(ds.back_func), sref, rmask);
            (gl.stencil_op_sep)(
                GL_FRONT,
                d3d11_stencil_op_to_gl(ds.front_fail),
                d3d11_stencil_op_to_gl(ds.front_depth_fail),
                d3d11_stencil_op_to_gl(ds.front_pass),
            );
            (gl.stencil_op_sep)(
                GL_BACK,
                d3d11_stencil_op_to_gl(ds.back_fail),
                d3d11_stencil_op_to_gl(ds.back_depth_fail),
                d3d11_stencil_op_to_gl(ds.back_pass),
            );
            (gl.stencil_mask)(ds.stencil_write_mask as u32);
        } else {
            (gl.disable)(GL_STENCIL_TEST);
        }
    }

    // Blend state (supports IndependentBlendEnable per-RT blend & write masks + AlphaToCoverage)
    let blend = dev.blends.get(&dev.blend_id).copied().unwrap_or_default();
    unsafe {
        if blend.alpha_to_coverage {
            (gl.enable)(GL_SAMPLE_ALPHA_TO_COVERAGE);
        } else {
            (gl.disable)(GL_SAMPLE_ALPHA_TO_COVERAGE);
        }
        (gl.blend_color)(
            dev.blend_factor[0],
            dev.blend_factor[1],
            dev.blend_factor[2],
            dev.blend_factor[3],
        );
        if blend.rts[0].logic_op_enable {
            (gl.enable)(GL_COLOR_LOGIC_OP);
            (gl.logic_op)(d3d11_logic_op_to_gl(blend.rts[0].logic_op));
        } else {
            (gl.disable)(GL_COLOR_LOGIC_OP);
        }
        if blend.independent_blend {
            for (i, rt) in blend.rts.iter().enumerate() {
                let idx = i as u32;
                if rt.enable {
                    (gl.enable_i)(GL_BLEND, idx);
                    (gl.blend_func_sep_i)(
                        idx,
                        d3d11_blend_to_gl(rt.src_color),
                        d3d11_blend_to_gl(rt.dst_color),
                        d3d11_blend_to_gl(rt.src_alpha),
                        d3d11_blend_to_gl(rt.dst_alpha),
                    );
                    (gl.blend_eq_sep_i)(
                        idx,
                        d3d11_blend_op_to_gl(rt.op_color),
                        d3d11_blend_op_to_gl(rt.op_alpha),
                    );
                } else {
                    (gl.disable_i)(GL_BLEND, idx);
                }
                (gl.color_mask_i)(
                    idx,
                    u8::from((rt.write_mask & 1) != 0),
                    u8::from((rt.write_mask & 2) != 0),
                    u8::from((rt.write_mask & 4) != 0),
                    u8::from((rt.write_mask & 8) != 0),
                );
            }
        } else {
            let rt0 = blend.rts[0];
            if rt0.enable {
                (gl.enable)(GL_BLEND);
                (gl.blend_func_sep)(
                    d3d11_blend_to_gl(rt0.src_color),
                    d3d11_blend_to_gl(rt0.dst_color),
                    d3d11_blend_to_gl(rt0.src_alpha),
                    d3d11_blend_to_gl(rt0.dst_alpha),
                );
                (gl.blend_eq_sep)(
                    d3d11_blend_op_to_gl(rt0.op_color),
                    d3d11_blend_op_to_gl(rt0.op_alpha),
                );
            } else {
                (gl.disable)(GL_BLEND);
            }
            (gl.color_mask)(
                u8::from((rt0.write_mask & 1) != 0),
                u8::from((rt0.write_mask & 2) != 0),
                u8::from((rt0.write_mask & 4) != 0),
                u8::from((rt0.write_mask & 8) != 0),
            );
        }
    }

    // A8 targets store alpha in red: blend and mask red as D3D11 does alpha.
    let outputs = PixelOutputs::bound(dev, &blend);
    for slot in (0..8usize).filter(|slot| outputs.alpha_only & 1 << slot != 0) {
        let rt = blend.rts[if blend.independent_blend { slot } else { 0 }];
        let idx = slot as u32;
        unsafe {
            if rt.enable {
                let src = d3d11_alpha_blend_to_gl_red(rt.src_alpha);
                let dst = d3d11_alpha_blend_to_gl_red(rt.dst_alpha);
                let op = d3d11_blend_op_to_gl(rt.op_alpha);
                (gl.blend_func_sep_i)(idx, src, dst, src, dst);
                (gl.blend_eq_sep_i)(idx, op, op);
            }
            (gl.color_mask_i)(idx, u8::from((rt.write_mask & 8) != 0), 0, 0, 0);
        }
    }

    // Link or fetch cached (VS, PS) GL program
    let key = (dev.vs_id, dev.ps_id, outputs);
    if !dev.programs.contains_key(&key) {
        let vs_src = dev.shaders.get(&dev.vs_id).map(|s| s.compiled.glsl.clone());
        let ps_src = dev.shaders.get(&dev.ps_id).map(|s| s.compiled.glsl.clone());
        let linked = match (vs_src, ps_src) {
            (Some(v), Some(p)) => match gl.link_graphics_program(&v, &outputs.apply(&p)) {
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
            bind_constant_buffer(
                gl,
                VS_CB_BINDING_BASE + slot as u32,
                res,
                dev.vs_cb_ranges[slot],
            );
        }
        if dev.ps_cbs[slot] != 0
            && let Some(res) = dev.resources.get_mut(&dev.ps_cbs[slot])
        {
            sync_resource_to_gl(gl, res);
            bind_constant_buffer(
                gl,
                PS_CB_BINDING_BASE + slot as u32,
                res,
                dev.ps_cb_ranges[slot],
            );
        }
    }

    // Bind PS & VS SRVs + samplers (textures, arrays, cubemaps, MSAA, typed TBO buffers, and SSBOs)
    for slot in 0..16usize {
        bind_srv_slot(
            gl,
            dev,
            dev.ps_srvs[slot],
            dev.ps_id,
            dev.ps_samplers,
            slot,
            PS_TEX_UNIT_BASE + slot as u32,
            PS_SRV_BUF_BINDING_BASE + slot as u32,
        );
        bind_srv_slot(
            gl,
            dev,
            dev.vs_srvs[slot],
            dev.vs_id,
            dev.vs_samplers,
            slot,
            VS_TEX_UNIT_BASE + slot as u32,
            VS_SRV_BUF_BINDING_BASE + ((slot as u32) & 7),
        );
    }

    // Bind PS UAVs (if set via OMSetRenderTargetsAndUnorderedAccessViews)
    for slot in 0..8usize {
        if dev.ps_uavs[slot] != 0 {
            bind_uav_slot(gl, dev, dev.ps_uavs[slot], slot as u32);
        }
    }

    // Bind Vertex Array & Input Layout attributes (stack-copied to avoid per-draw Vec clone,
    // and only toggle changed attribute locations instead of disabling all 16 every draw).
    unsafe { (gl.bind_vao)(gl.vao) };
    let prev_mask = gl.enabled_attrib_mask.get();
    let mut new_mask = 0u32;
    let mut stack_elems = [InputElement {
        slot: 0,
        offset: 0,
        format: 0,
        step_rate: 0,
        register: 0,
        per_instance: false,
    }; 32];
    let mut n_stack = 0usize;
    let mut overflow_elems: Option<Vec<InputElement>> = None;
    if let Some(elems) = dev.layouts.get(&dev.ia_layout) {
        if elems.len() <= stack_elems.len() {
            n_stack = elems.len();
            stack_elems[..n_stack].copy_from_slice(elems);
        } else {
            overflow_elems = Some(elems.clone());
        }
    }
    let elem_slice: &[InputElement] = match overflow_elems.as_deref() {
        Some(v) => v,
        None => &stack_elems[..n_stack],
    };
    for &el in elem_slice {
        let slot = (el.slot as usize).min(15);
        let (vb_id, stride, vb_off) = dev.ia_vbs[slot];
        if vb_id == 0 {
            continue;
        }
        if let Some(res) = dev.resources.get_mut(&vb_id) {
            sync_resource_to_gl(gl, res);
            let (comps, gl_ty, norm, is_int) = dxgi_vertex_format(el.format);
            let byte_off = (vb_off + el.offset) as usize;
            let bit = if el.register < 32 {
                1u32.wrapping_shl(el.register)
            } else {
                0
            };
            unsafe {
                (gl.bind_buffer)(GL_ARRAY_BUFFER, res.gl_buf);
                if bit == 0 || (prev_mask & bit) == 0 {
                    (gl.enable_attrib)(el.register);
                }
                new_mask |= bit;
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
                (gl.attrib_divisor)(el.register, if el.per_instance { el.step_rate } else { 0 });
            }
        }
    }
    let mut to_disable = prev_mask & !new_mask;
    while to_disable != 0 {
        let loc = to_disable.trailing_zeros();
        unsafe { (gl.disable_attrib)(loc) };
        to_disable &= to_disable - 1;
    }
    gl.enabled_attrib_mask.set(new_mask);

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

// Shared-surface WDDM DDI constants & private-driver-data descriptors.
const D3D10_DDI_RESOURCE_MISC_SHARED: u32 = 0x0000_0002;
const D3D10_DDI_RESOURCE_MISC_SHARED_KEYEDMUTEX: u32 = 0x0000_0010;
const D3D11_DDI_RESOURCE_MISC_SHARED_KEYEDMUTEX: u32 = 0x0000_0100;
const D3D11_DDI_RESOURCE_MISC_SHARED_NTHANDLE: u32 = 0x0000_0800;
const SHARED_RESOURCE_MISC_MASK: u32 = D3D10_DDI_RESOURCE_MISC_SHARED
    | D3D10_DDI_RESOURCE_MISC_SHARED_KEYEDMUTEX
    | D3D11_DDI_RESOURCE_MISC_SHARED_KEYEDMUTEX
    | D3D11_DDI_RESOURCE_MISC_SHARED_NTHANDLE;

// DXGI_DDI_PRIMARY_DESC / D3DDDI_ALLOCATIONINFO flags (WinSDK dxgiddi.h / d3dumddi.h).
const DXGI_DDI_PRIMARY_OPTIONAL: u32 = 0x0000_0001;
const DXGI_DDI_PRIMARY_DRIVER_FLAG_NO_SCANOUT: u32 = 0x0000_0001;
const D3DDDI_ALLOCATION_FLAG_PRIMARY: u32 = 0x0000_0001;

const GB_WDDM_ALLOC_MAGIC: u32 = 0x4742_414c; // "GBAL"
const GB_WDDM_ALLOC_FLAG_NON_BGRA32: u32 = 0x0000_0002;
const GB_WDDM_ALLOC_FLAG_PRIMARY: u32 = 0x0000_0004;
const GB_WDDM_SEGMENT_BYTES: u32 = 0x4000_0000;
const GB_SHARED_RES_MAGIC: u32 = 0x4742_5352; // "GBSR"
const GB_SHARED_RES_VERSION: u32 = 1;

// D3DDDICB_LOCKFLAGS: ReadOnly(0x01), WriteOnly(0x02), LockEntire(0x10).
const D3DDDI_LOCK_READ_ENTIRE: u32 = 0x01 | 0x10;
const D3DDDI_LOCK_WRITE_ENTIRE: u32 = 0x02 | 0x10;

#[repr(C)]
#[derive(Clone, Copy)]
struct SharedResourceDesc {
    magic: u32,
    version: u32,
    dim: u32,
    format: u32,
    width: u32,
    height: u32,
    depth: u32,
    mip_levels: u32,
    array_size: u32,
    sample_count: u32,
    usage: u32,
    bind_flags: u32,
    misc_flags: u32,
    byte_stride: u32,
    row_pitch: u32,
    byte_size: u32,
}

#[repr(C)]
struct D3dddiOpenAllocationInfo {
    h_allocation: u32,
    _pad0: u32,
    p_private_driver_data: *const c_void,
    private_driver_data_size: u32,
    _pad1: u32,
}

#[repr(C)]
struct D3d10DdiArgOpenResource {
    num_allocations: u32,
    _pad0: u32,
    p_open_allocation_info: *const D3dddiOpenAllocationInfo,
    h_km_resource: u32,
    _pad1: u32,
    p_private_driver_data: *const c_void,
    private_driver_data_size: u32,
    _pad2: u32,
}

#[repr(C)]
struct DxgiResolveSharedArgs {
    device: *const c_void,
    resource: *const c_void,
}

fn dxgi_to_d3dddi_format(dxgi_fmt: u32) -> (u32, u32) {
    match dxgi_fmt {
        87 | 90 | 91 => (21, 0), // B8G8R8A8 -> D3DDDIFMT_A8R8G8B8
        88 | 92 | 93 => (22, 0), // B8G8R8X8 -> D3DDDIFMT_X8R8G8B8
        27..=29 => (32, GB_WDDM_ALLOC_FLAG_NON_BGRA32), // R8G8B8A8 -> D3DDDIFMT_A8B8G8R8
        23 | 24 => (31, GB_WDDM_ALLOC_FLAG_NON_BGRA32), // R10G10B10A2 -> D3DDDIFMT_A2B10G10R10
        10 => (113, GB_WDDM_ALLOC_FLAG_NON_BGRA32), // R16G16B16A16F -> D3DDDIFMT_A16B16G16R16F
        65 => (28, GB_WDDM_ALLOC_FLAG_NON_BGRA32), // A8 -> D3DDDIFMT_A8
        85 => (23, GB_WDDM_ALLOC_FLAG_NON_BGRA32), // B5G6R5 -> D3DDDIFMT_R5G6B5
        86 => (25, GB_WDDM_ALLOC_FLAG_NON_BGRA32), // B5G5R5A1 -> D3DDDIFMT_A1R5G5B5
        _ => (21, GB_WDDM_ALLOC_FLAG_NON_BGRA32),
    }
}

fn d3dddi_to_dxgi_format(d3d_fmt: u32) -> u32 {
    match d3d_fmt {
        21 => 87,  // D3DDDIFMT_A8R8G8B8 -> B8G8R8A8_UNORM
        22 => 88,  // D3DDDIFMT_X8R8G8B8 -> B8G8R8X8_UNORM
        32 => 28,  // D3DDDIFMT_A8B8G8R8 -> R8G8B8A8_UNORM
        31 => 24,  // D3DDDIFMT_A2B10G10R10 -> R10G10B10A2_UNORM
        113 => 10, // D3DDDIFMT_A16B16G16R16F -> R16G16B16A16_FLOAT
        28 => 65,  // D3DDDIFMT_A8 -> A8_UNORM
        23 => 85,  // D3DDDIFMT_R5G6B5 -> B5G6R5_UNORM
        25 => 86,  // D3DDDIFMT_A1R5G5B5 -> B5G5R5A1_UNORM
        _ => 87,
    }
}

// Copy rows between a CPU subresource buffer and a locked kernel allocation.
// Must run with SudGuard dropped (zero Linux syscalls / Rust allocations).
unsafe fn km_lock_copy_out(
    cb: KmCallbacks,
    h_alloc: &mut u32,
    src: &[u8],
    src_pitch: u32,
    dst_pitch: u32,
    rows: u32,
) -> Result<(), i32> {
    if *h_alloc == 0 || cb.rt == 0 || dst_pitch == 0 {
        return Err(E_INVALIDARG);
    }
    let lock = cb.kmt.lock.ok_or(E_NOTIMPL)?;
    let unlock = cb.kmt.unlock.ok_or(E_NOTIMPL)?;
    let mut mapping = D3dddiCbLock {
        h_allocation: *h_alloc,
        flags: D3DDDI_LOCK_WRITE_ENTIRE,
        ..unsafe { core::mem::zeroed() }
    };
    check_callback(unsafe { lock(cb.rt, &mut mapping) })?;
    if mapping.h_allocation != 0 {
        *h_alloc = mapping.h_allocation;
    }
    let valid = mapping.h_allocation != 0 && !mapping.p_data.is_null();
    if valid {
        let sp = src_pitch as usize;
        let dp = dst_pitch as usize;
        let copy_row = sp.min(dp);
        if sp == dp {
            let n = src.len().min(sp.saturating_mul(rows as usize));
            unsafe { ptr::copy_nonoverlapping(src.as_ptr(), mapping.p_data, n) };
        } else {
            for y in 0..(rows as usize) {
                let s_off = y.saturating_mul(sp);
                let d_off = y.saturating_mul(dp);
                if s_off.saturating_add(copy_row) <= src.len() {
                    unsafe {
                        ptr::copy_nonoverlapping(
                            src.as_ptr().add(s_off),
                            mapping.p_data.add(d_off),
                            copy_row,
                        );
                    }
                }
            }
        }
    }
    let unlock_args = D3dddiCbUnlock {
        num_allocations: 1,
        _pad0: 0,
        ph_allocations: h_alloc,
    };
    check_callback(unsafe { unlock(cb.rt, &unlock_args) })?;
    if !valid {
        return Err(E_FAIL);
    }
    Ok(())
}

unsafe fn km_lock_copy_in(
    cb: KmCallbacks,
    h_alloc: &mut u32,
    dst: &mut [u8],
    dst_pitch: u32,
    src_pitch: u32,
    rows: u32,
) -> Result<(), i32> {
    if *h_alloc == 0 || cb.rt == 0 || dst_pitch == 0 {
        return Err(E_INVALIDARG);
    }
    let lock = cb.kmt.lock.ok_or(E_NOTIMPL)?;
    let unlock = cb.kmt.unlock.ok_or(E_NOTIMPL)?;
    let mut mapping = D3dddiCbLock {
        h_allocation: *h_alloc,
        flags: D3DDDI_LOCK_READ_ENTIRE,
        ..unsafe { core::mem::zeroed() }
    };
    let mut lock_res = check_callback(unsafe { lock(cb.rt, &mut mapping) });
    if lock_res == Err(E_INVALIDARG) {
        mapping = D3dddiCbLock {
            h_allocation: *h_alloc,
            flags: 1,
            ..unsafe { core::mem::zeroed() }
        };
        lock_res = check_callback(unsafe { lock(cb.rt, &mut mapping) });
    }
    lock_res?;
    if mapping.h_allocation != 0 {
        *h_alloc = mapping.h_allocation;
    }
    let valid = mapping.h_allocation != 0 && !mapping.p_data.is_null();
    if valid {
        let dp = dst_pitch as usize;
        let sp = if src_pitch == 0 {
            dp
        } else {
            src_pitch as usize
        };
        let copy_row = sp.min(dp);
        if sp == dp {
            let n = dst.len().min(dp.saturating_mul(rows as usize));
            unsafe { ptr::copy_nonoverlapping(mapping.p_data, dst.as_mut_ptr(), n) };
        } else {
            for y in 0..(rows as usize) {
                let s_off = y.saturating_mul(sp);
                let d_off = y.saturating_mul(dp);
                if d_off.saturating_add(copy_row) <= dst.len() {
                    unsafe {
                        ptr::copy_nonoverlapping(
                            mapping.p_data.add(s_off),
                            dst.as_mut_ptr().add(d_off),
                            copy_row,
                        );
                    }
                }
            }
        }
    }
    let unlock_args = D3dddiCbUnlock {
        num_allocations: 1,
        _pad0: 0,
        ph_allocations: h_alloc,
    };
    check_callback(unsafe { unlock(cb.rt, &unlock_args) })?;
    if !valid {
        return Err(E_FAIL);
    }
    Ok(())
}

const GB_WDDM_ESCAPE_MAGIC: u32 = 0x4742_4553; // "GBES"
const GB_WDDM_ESCAPE_OP_READ_ALLOC: u32 = 1;
const GB_WDDM_ESCAPE_CHUNK_BYTES: usize = 64 * 1024;

#[repr(C)]
struct GbWddmEscapeRead {
    magic: u32,
    op: u32,
    h_alloc: u32,
    byte_offset: u32,
    byte_len: u32,
    out_copied: u32,
}

#[repr(C)]
struct D3dddiCbEscape {
    h_device: usize,
    flags: u32,
    _pad0: u32,
    p_private_driver_data: *mut c_void,
    private_driver_data_size: u32,
    _pad1: u32,
    h_context: usize,
}

// Fallback read path for opened non-CPU-visible shared allocations (e.g.
// D3DKMDT_GDISURFACE_TEXTURE) where dxgkrnl rejects NtGdiDdDDILock.
// Must run with SudGuard dropped (invokes Windows runtime callback).
#[allow(clippy::too_many_arguments)]
unsafe fn km_escape_copy_in(
    cb: KmCallbacks,
    h_alloc: u32,
    dst: &mut [u8],
    dst_pitch: u32,
    src_pitch: u32,
    rows: u32,
    pkt: &mut [u8],
    raw: &mut [u8],
) -> Result<(), i32> {
    if h_alloc == 0 || cb.rt == 0 || cb.rt_adapter == 0 {
        return Err(E_INVALIDARG);
    }
    let escape = cb.kmt.escape.ok_or(E_NOTIMPL)?;
    let dp = dst_pitch as usize;
    let sp = if src_pitch == 0 {
        dp
    } else {
        src_pitch as usize
    };
    let rows_u = rows as usize;
    let total_src = sp.saturating_mul(rows_u);
    if total_src == 0 {
        return Ok(());
    }
    let hdr_sz = core::mem::size_of::<GbWddmEscapeRead>();
    let pkt_need = hdr_sz.saturating_add(GB_WDDM_ESCAPE_CHUNK_BYTES.min(total_src));
    if pkt.len() < pkt_need || (sp != dp && raw.len() < total_src) {
        return Err(E_INVALIDARG);
    }
    let target_len = if sp == dp {
        dst.len().min(total_src)
    } else {
        total_src
    };
    let mut off = 0usize;
    while off < target_len {
        let chunk = (target_len - off).min(GB_WDDM_ESCAPE_CHUNK_BYTES);
        let hdr = GbWddmEscapeRead {
            magic: GB_WDDM_ESCAPE_MAGIC,
            op: GB_WDDM_ESCAPE_OP_READ_ALLOC,
            h_alloc,
            byte_offset: u32::try_from(off).map_err(|_| E_INVALIDARG)?,
            byte_len: chunk as u32,
            out_copied: 0,
        };
        unsafe { ptr::write_unaligned(pkt.as_mut_ptr().cast::<GbWddmEscapeRead>(), hdr) };
        let esc = D3dddiCbEscape {
            h_device: cb.rt,
            flags: 0,
            _pad0: 0,
            p_private_driver_data: pkt.as_mut_ptr().cast(),
            private_driver_data_size: (hdr_sz + chunk) as u32,
            _pad1: 0,
            h_context: 0,
        };
        // PFND3DDDI_ESCAPECB takes (HANDLE hAdapter, const D3DDDICB_ESCAPE *).
        // Pass hRTAdapter directly; d3d11.dll dereferences arg 1 unconditionally for Flags==0.
        check_callback(unsafe { escape(cb.rt_adapter, &esc) })?;
        let out_hdr = unsafe { ptr::read_unaligned(pkt.as_ptr().cast::<GbWddmEscapeRead>()) };
        let copied = out_hdr.out_copied as usize;
        if copied == 0 || copied > chunk {
            return Err(E_FAIL);
        }
        if sp == dp {
            dst[off..off + copied].copy_from_slice(&pkt[hdr_sz..hdr_sz + copied]);
        } else {
            raw[off..off + copied].copy_from_slice(&pkt[hdr_sz..hdr_sz + copied]);
        }
        off += copied;
    }
    if sp != dp {
        let copy_row = sp.min(dp);
        for y in 0..rows_u {
            let s_off = y.saturating_mul(sp);
            let d_off = y.saturating_mul(dp);
            if s_off.saturating_add(copy_row) <= raw.len()
                && d_off.saturating_add(copy_row) <= dst.len()
            {
                dst[d_off..d_off + copy_row].copy_from_slice(&raw[s_off..s_off + copy_row]);
            }
        }
    }
    Ok(())
}

const GB_WDDM_DMA_NOOP_MAGIC: u32 = 0x4742_4E50; // "GBNP"

unsafe fn km_render_page_in(
    cb: KmCallbacks,
    h_ctx: usize,
    bufs: &mut KmRenderBuffers,
    h_alloc: u32,
) -> Result<(), i32> {
    if h_ctx == 0 || h_alloc == 0 || cb.rt == 0 || !bufs.is_valid() {
        return Err(E_INVALIDARG);
    }
    let render = cb.kmt.render.ok_or(E_NOTIMPL)?;
    unsafe {
        ptr::write_unaligned(bufs.cmd_buf as *mut u32, GB_WDDM_DMA_NOOP_MAGIC);
        let alloc_ptr = bufs.alloc_list as *mut D3dddiAllocationList;
        ptr::write(
            alloc_ptr,
            D3dddiAllocationList {
                h_allocation: 0,
                flags: 0,
            },
        );
        ptr::write(
            alloc_ptr.add(1),
            D3dddiAllocationList {
                h_allocation: h_alloc,
                flags: 0,
            },
        );
        let patch_ptr = bufs.patch_list as *mut D3dddiPatchLocationList;
        ptr::write(
            patch_ptr,
            D3dddiPatchLocationList {
                allocation_index: 1,
                slot_id: 1,
                driver_id: 0,
                allocation_offset: 0,
                patch_offset: 4,
                split_offset: 0,
            },
        );
    }
    let mut args = D3dddiCbRender {
        command_length: 4,
        command_offset: 0,
        num_allocations: 2,
        num_patch_locations: 1,
        h_context: h_ctx,
        ..unsafe { core::mem::zeroed() }
    };
    check_callback(unsafe { render(cb.rt, &mut args) })?;
    if !args.p_new_command_buffer.is_null() {
        bufs.cmd_buf = args.p_new_command_buffer as usize;
        bufs.cmd_sz = args.new_command_buffer_size;
    }
    if !args.p_new_allocation_list.is_null() {
        bufs.alloc_list = args.p_new_allocation_list as usize;
        bufs.alloc_sz = args.new_allocation_list_size;
    }
    if !args.p_new_patch_location_list.is_null() {
        bufs.patch_list = args.p_new_patch_location_list as usize;
        bufs.patch_sz = args.new_patch_location_list_size;
    }
    Ok(())
}

// Refresh one opened shared resource from its kernel allocation before a consumer reads it.
// Takes ownership of the active SudGuard and returns a fresh SudGuard after any callback.
fn pull_opened_shared_res(guard: SudGuard, dev_id: u64, res_id: u64) -> SudGuard {
    let job = with_umd11(|st| {
        let dev = st.devices.get_mut(&dev_id)?;
        if dev.callbacks.rt == 0
            || dev.callbacks.kmt.lock.is_none()
            || dev.callbacks.kmt.unlock.is_none()
        {
            return None;
        }
        let (h_alloc, dst_pitch, src_pitch, rows, data_len) = {
            let res = dev.resources.get(&res_id)?;
            if !res.opened_shared || res.gpu_written {
                return None;
            }
            let sr = res.subresources.first()?;
            if sr.km_alloc == 0 || sr.data.is_empty() {
                return None;
            }
            let fi = dxgi_format_to_gl(res.format, res.bind_flags);
            let rows = if fi.is_compressed {
                sr.height.div_ceil(4).max(1)
            } else {
                sr.height.max(1)
            };
            (sr.km_alloc, sr.row_pitch, res.km_pitch, rows, sr.data.len())
        };
        let (km_ctx, km_render) = if dev.km_ctx != 0 && dev.km_render.is_valid() {
            (
                core::mem::take(&mut dev.km_ctx),
                core::mem::take(&mut dev.km_render),
            )
        } else {
            (0, KmRenderBuffers::default())
        };
        Some((
            dev.callbacks,
            km_ctx,
            km_render,
            h_alloc,
            dst_pitch,
            src_pitch,
            rows,
            vec![0u8; data_len],
        ))
    });
    let Some((cb, km_ctx, mut km_render, mut h_alloc, dst_pitch, src_pitch, rows, mut buf)) = job
    else {
        return guard;
    };
    let sp = if src_pitch == 0 {
        dst_pitch as usize
    } else {
        src_pitch as usize
    };
    let dp = dst_pitch as usize;
    let total_src = sp.saturating_mul(rows as usize);
    let hdr_sz = core::mem::size_of::<GbWddmEscapeRead>();
    let mut esc_pkt = if total_src == 0 {
        Vec::new()
    } else {
        vec![0u8; hdr_sz.saturating_add(GB_WDDM_ESCAPE_CHUNK_BYTES.min(total_src))]
    };
    let mut esc_raw = if sp == dp || total_src == 0 {
        Vec::new()
    } else {
        vec![0u8; total_src]
    };
    drop(guard);
    let mut render_res: Option<Result<(), i32>> = None;
    let copy_res: Result<(), (i32, Option<i32>)> =
        unsafe { km_lock_copy_in(cb, &mut h_alloc, &mut buf, dst_pitch, src_pitch, rows) }.or_else(
            |lock_err| {
                let first_esc = unsafe {
                    km_escape_copy_in(
                        cb,
                        h_alloc,
                        &mut buf,
                        dst_pitch,
                        src_pitch,
                        rows,
                        &mut esc_pkt,
                        &mut esc_raw,
                    )
                };
                if first_esc.is_ok() {
                    return Ok(());
                }
                let mut esc_err = first_esc.unwrap_err();
                if km_ctx != 0 && km_render.is_valid() {
                    let rr = unsafe { km_render_page_in(cb, km_ctx, &mut km_render, h_alloc) };
                    render_res = Some(rr);
                    if rr.is_ok() {
                        for _ in 0..15 {
                            match unsafe {
                                km_escape_copy_in(
                                    cb,
                                    h_alloc,
                                    &mut buf,
                                    dst_pitch,
                                    src_pitch,
                                    rows,
                                    &mut esc_pkt,
                                    &mut esc_raw,
                                )
                            } {
                                Ok(()) => return Ok(()),
                                Err(e) => esc_err = e,
                            }
                            let _sleep_guard = SudGuard::enter();
                            std::thread::sleep(std::time::Duration::from_millis(2));
                        }
                    }
                }
                Err((lock_err, Some(esc_err)))
            },
        );
    let ok = copy_res.is_ok();
    let mut guard = SudGuard::enter();
    if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        eprintln!(
            "[glassbone-d3d11] pull_opened_shared_res(dev=0x{dev_id:x}, res=0x{res_id:x}, h_alloc=0x{h_alloc:x}, dst_p={dst_pitch}, src_p={src_pitch}, rows={rows}, render={render_res:?}) -> {copy_res:?}"
        );
    }
    let mut orphaned_ctx = 0usize;
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            if km_ctx != 0 {
                if dev.km_ctx == 0 {
                    dev.km_ctx = km_ctx;
                    dev.km_render = km_render;
                } else {
                    orphaned_ctx = km_ctx;
                }
            }
            if ok
                && let Some(res) = dev.resources.get_mut(&res_id)
                && let Some(sr) = res.subresources.first_mut()
            {
                sr.km_alloc = h_alloc;
                if sr.data.len() == buf.len() {
                    sr.data.copy_from_slice(&buf);
                    sr.dirty_cpu = true;
                }
            }
        } else if km_ctx != 0 {
            orphaned_ctx = km_ctx;
        }
    });
    if orphaned_ctx != 0 {
        drop(guard);
        unsafe { cb.destroy(orphaned_ctx) };
        guard = SudGuard::enter();
    }
    drop((buf, esc_pkt, esc_raw));
    guard
}

unsafe extern "win64" fn ddi_create_resource(
    hdev: *mut c_void,
    p_create: *const u8,
    hres: *mut c_void,
    hrt_res: *mut c_void,
) {
    let guard = SudGuard::enter();
    if p_create.is_null() {
        return;
    }
    let dev_id = unsafe { read_drv_id(hdev) };
    let res_id = alloc_id();
    unsafe { write_drv_id(hres, res_id) };

    let iface_major = with_umd11(|st| st.devices.get(&dev_id).map_or(11, |d| d.iface_major));
    let primary_desc = unsafe { *(p_create.add(56) as *const *mut u8) };
    type KmAllocJob = (
        KmCallbacks,
        SharedResourceDesc,
        [u32; 8],
        Option<Vec<u8>>,
        bool,
        bool,
        bool,
        u32,
    );
    let mut km_alloc_job: Option<KmAllocJob> = None;

    unsafe {
        let mip_ptr = *(p_create as *const *const u32);
        let init_ptr = *(p_create.add(8) as *const *const u8);
        let dim = *(p_create.add(16) as *const u32);
        let usage = *(p_create.add(20) as *const u32);
        let bind_flags = *(p_create.add(24) as *const u32);
        let misc_flags = *(p_create.add(32) as *const u32);
        let format = *(p_create.add(36) as *const u32);
        let sample_count = (*(p_create.add(40) as *const u32)).max(1);
        let mip_levels = (*(p_create.add(48) as *const u32)).clamp(1, 16);
        let array_size = if dim == 1 || dim == 6 || dim == 4 {
            1
        } else if dim == 5 {
            (*(p_create.add(52) as *const u32)).clamp(6, 64)
        } else {
            (*(p_create.add(52) as *const u32)).clamp(1, 2048)
        };
        let mut want_primary = false;
        let mut is_optional_primary = false;
        let mut primary_vidpn = 0u32;
        if !primary_desc.is_null() {
            let p_flags = *(primary_desc as *const u32);
            primary_vidpn = *(primary_desc.add(4) as *const u32);
            is_optional_primary = (p_flags & DXGI_DDI_PRIMARY_OPTIONAL) != 0;
            want_primary = true;
            if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                eprintln!(
                    "[glassbone-d3d11] CreateResource primary_desc: flags=0x{p_flags:x} opt={is_optional_primary} vidpn={primary_vidpn} want_primary={want_primary} fmt={format} bind=0x{bind_flags:x} misc=0x{misc_flags:x}"
                );
            }
        }
        let byte_stride = if iface_major >= 11 {
            *(p_create.add(64) as *const u32)
        } else {
            0
        };
        let (width, height, depth) = if !mip_ptr.is_null() {
            (
                (*mip_ptr).max(1),
                (*mip_ptr.add(1)).max(1),
                (*mip_ptr.add(2)).max(1),
            )
        } else {
            (1, 1, 1)
        };
        if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
            && (!primary_desc.is_null() || width >= 64)
        {
            static CR_LOG: AtomicU64 = AtomicU64::new(0);
            if CR_LOG.fetch_add(1, Ordering::Relaxed) < 80 {
                eprintln!(
                    "[glassbone-d3d11] ddi_create_resource(dev=0x{dev_id:x}, res=0x{res_id:x}, dim={dim}, {width}x{height}, fmt={format}, bind=0x{bind_flags:x}, misc=0x{misc_flags:x}, prim={})",
                    !primary_desc.is_null()
                );
            }
        }

        let fi = dxgi_format_to_gl(format, bind_flags);
        let is_buf = dim == 1 || dim == 6;
        let num_subres = if is_buf {
            1usize
        } else {
            (mip_levels as usize).saturating_mul(array_size as usize)
        };
        let mut subresources = Vec::with_capacity(num_subres);

        for sub_idx in 0..num_subres {
            let mip = if is_buf {
                0
            } else {
                (sub_idx as u32) % mip_levels
            };
            let (mw, mh, md) = if is_buf {
                (width, 1, 1)
            } else if !mip_ptr.is_null() {
                // D3D10DDI_MIPINFO has 6 u32 fields (24 bytes) per mip level
                let mp = mip_ptr.add((mip as usize) * 6);
                ((*mp).max(1), (*mp.add(1)).max(1), (*mp.add(2)).max(1))
            } else {
                (
                    (width >> mip).max(1),
                    (height >> mip).max(1),
                    (depth >> mip).max(1),
                )
            };
            let (row_pitch, slice_pitch, byte_size) = if is_buf {
                (mw, mw, mw as usize)
            } else {
                fi.subresource_layout(mw, mh, md)
            };
            let mut data = vec![0u8; byte_size].into_boxed_slice();
            if !init_ptr.is_null() {
                // D3D10_DDIARG_SUBRESOURCE_UP (x64): pSysMem(8) + SysMemPitch(4) + SysMemSlicePitch(4) = 16 bytes
                let entry = init_ptr.add(sub_idx * 16);
                let sys_mem = *(entry as *const *const u8);
                let sys_pitch = *(entry.add(8) as *const u32) as usize;
                let sys_slice_pitch = *(entry.add(12) as *const u32) as usize;
                if !sys_mem.is_null() {
                    if is_buf {
                        ptr::copy_nonoverlapping(sys_mem, data.as_mut_ptr(), byte_size);
                    } else {
                        let dst_row = row_pitch as usize;
                        let dst_slice = slice_pitch as usize;
                        let src_row = if sys_pitch == 0 { dst_row } else { sys_pitch };
                        let src_slice = if sys_slice_pitch == 0 {
                            dst_slice
                        } else {
                            sys_slice_pitch
                        };
                        let rows = if fi.is_compressed {
                            mh.div_ceil(4).max(1) as usize
                        } else {
                            mh as usize
                        };
                        let copy_row = dst_row.min(src_row);
                        for z in 0..(md as usize) {
                            for y in 0..rows {
                                let dst_off = z * dst_slice + y * dst_row;
                                let src_off = z * src_slice + y * src_row;
                                if dst_off + copy_row <= data.len() {
                                    ptr::copy_nonoverlapping(
                                        sys_mem.add(src_off),
                                        data.as_mut_ptr().add(dst_off),
                                        copy_row,
                                    );
                                }
                            }
                        }
                    }
                }
            }
            subresources.push(SubresourceData {
                width: mw,
                height: mh,
                depth: md,
                row_pitch,
                slice_pitch,
                data,
                dirty_cpu: true,
                dirty_km: false,
                gpu_written: false,
                km_alloc: 0,
            });
        }

        let want_shared = (misc_flags & SHARED_RESOURCE_MISC_MASK) != 0
            && !is_buf
            && !hrt_res.is_null()
            && !subresources.is_empty()
            && width <= 16384
            && height <= 16384;
        let want_km_primary = want_primary
            && !is_buf
            && !hrt_res.is_null()
            && !subresources.is_empty()
            && width <= 16384
            && height <= 16384;
        let km_pitch = subresources.first().map_or(0, |s| s.row_pitch);

        with_umd11(|st| {
            if let Some(dev) = st.devices.get_mut(&dev_id) {
                if (want_shared || want_km_primary)
                    && dev.callbacks.rt != 0
                    && dev.callbacks.kmt.allocate.is_some()
                    && let Some(sr0) = subresources.first()
                    && !sr0.data.is_empty()
                    && sr0.data.len() <= GB_WDDM_SEGMENT_BYTES as usize
                {
                    let byte_size = sr0.data.len() as u32;
                    let (d3d_fmt, gbal_flags) = dxgi_to_d3dddi_format(format);
                    let desc = SharedResourceDesc {
                        magic: GB_SHARED_RES_MAGIC,
                        version: GB_SHARED_RES_VERSION,
                        dim,
                        format,
                        width,
                        height,
                        depth,
                        mip_levels,
                        array_size,
                        sample_count,
                        usage,
                        bind_flags,
                        misc_flags,
                        byte_stride,
                        row_pitch: sr0.row_pitch,
                        byte_size,
                    };
                    let gbal = [
                        GB_WDDM_ALLOC_MAGIC,
                        byte_size,
                        width,
                        height,
                        sr0.row_pitch,
                        d3d_fmt,
                        gbal_flags
                            | if want_km_primary {
                                GB_WDDM_ALLOC_FLAG_PRIMARY
                            } else {
                                0
                            },
                        if want_km_primary { primary_vidpn } else { 0 },
                    ];
                    let init_bytes = (!init_ptr.is_null()).then(|| sr0.data.to_vec());
                    km_alloc_job = Some((
                        dev.callbacks,
                        desc,
                        gbal,
                        init_bytes,
                        want_shared,
                        want_km_primary,
                        is_optional_primary,
                        primary_vidpn,
                    ));
                }
                dev.resources.insert(
                    res_id,
                    D3d11Resource {
                        dim,
                        format,
                        width,
                        height,
                        depth,
                        mip_levels,
                        array_size,
                        sample_count,
                        usage,
                        bind_flags,
                        misc_flags,
                        byte_stride,
                        subresources,
                        gl_buf: 0,
                        own_view: None,
                        view_copies: Vec::new(),
                        gl_tex: 0,
                        gl_target: GL_TEXTURE_2D,
                        gpu_written: false,
                        last_map_read_only: false,
                        hrt_res: 0,
                        km_resource: 0,
                        km_pitch,
                        is_shared: false,
                        opened_shared: false,
                    },
                );
            }
        });
    }

    if let Some((
        cb,
        desc,
        mut gbal,
        init_bytes,
        is_shared,
        is_primary,
        is_optional,
        vid_pn_source_id,
    )) = km_alloc_job
    {
        let rows = if dxgi_format_to_gl(desc.format, desc.bind_flags).is_compressed {
            desc.height.div_ceil(4).max(1)
        } else {
            desc.height.max(1)
        };
        drop(guard);
        let mut alloc_info = D3dddiAllocationInfo {
            p_private_driver_data: gbal.as_mut_ptr().cast(),
            private_driver_data_size: core::mem::size_of_val(&gbal) as u32,
            vid_pn_source_id: if is_primary { vid_pn_source_id } else { 0 },
            flags: if is_primary {
                D3DDDI_ALLOCATION_FLAG_PRIMARY
            } else {
                0
            },
            ..unsafe { core::mem::zeroed() }
        };
        let mut alloc_args = D3dddiCbAllocate {
            p_private_driver_data: ptr::from_ref(&desc).cast(),
            private_driver_data_size: core::mem::size_of::<SharedResourceDesc>() as u32,
            _pad0: 0,
            h_resource: hrt_res as usize,
            h_km_resource: 0,
            num_allocations: 1,
            p_allocation_info: &mut alloc_info,
        };
        let mut h_alloc = 0u32;
        let mut h_km_res = 0u32;
        let mut prim_log: Option<(i32, u32)> = None;
        let mut fb_log: Option<(i32, u32)> = None;
        if let Some(alloc_fn) = cb.kmt.allocate {
            let mut hr = unsafe { alloc_fn(cb.rt, &mut alloc_args) };
            if is_primary {
                prim_log = Some((hr, alloc_info.h_allocation));
            }
            if is_primary && is_optional && (hr != S_OK || alloc_info.h_allocation == 0) {
                if !primary_desc.is_null() {
                    // DXGI_DDI_PRIMARY_DESC: Flags(0), VidPnSourceId(4), ModeDesc(8..40), DriverFlags(40).
                    unsafe {
                        *(primary_desc.add(40) as *mut u32) |=
                            DXGI_DDI_PRIMARY_DRIVER_FLAG_NO_SCANOUT;
                    }
                }
                gbal[6] &= !GB_WDDM_ALLOC_FLAG_PRIMARY;
                gbal[7] = 0;
                alloc_info.p_private_driver_data = gbal.as_mut_ptr().cast();
                alloc_info.flags = 0;
                alloc_info.vid_pn_source_id = 0;
                alloc_info.h_allocation = 0;
                alloc_args.h_km_resource = 0;
                hr = unsafe { alloc_fn(cb.rt, &mut alloc_args) };
                fb_log = Some((hr, alloc_info.h_allocation));
            }
            if is_primary
                && hr == S_OK
                && alloc_info.h_allocation != 0
                && fb_log.is_none()
                && !primary_desc.is_null()
            {
                // DXGI_DDI_PRIMARY_DESC: Flags(0), VidPnSourceId(4), ModeDesc(8..40), DriverFlags(40).
                unsafe {
                    *(primary_desc.add(40) as *mut u32) = 0;
                }
            }
            if hr == S_OK && alloc_info.h_allocation != 0 {
                h_alloc = alloc_info.h_allocation;
                h_km_res = if alloc_args.h_km_resource != 0 {
                    alloc_args.h_km_resource
                } else {
                    h_alloc
                };
                if let Some(ref bytes) = init_bytes {
                    let _ = unsafe {
                        km_lock_copy_out(
                            cb,
                            &mut h_alloc,
                            bytes,
                            desc.row_pitch,
                            desc.row_pitch,
                            rows,
                        )
                    };
                }
            }
        }
        let _guard = SudGuard::enter();
        if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
            if let Some((hr, ha)) = prim_log {
                eprintln!(
                    "[glassbone-d3d11] CreateResource primary AllocateCb(opt={is_optional}, vidpn={vid_pn_source_id}) -> 0x{hr:08x} h_alloc=0x{ha:x}"
                );
            }
            if let Some((hr, ha)) = fb_log {
                eprintln!(
                    "[glassbone-d3d11] CreateResource optional primary fallback AllocateCb -> 0x{hr:08x} h_alloc=0x{ha:x}"
                );
            }
        }
        if h_alloc != 0 {
            with_umd11(|st| {
                if let Some(dev) = st.devices.get_mut(&dev_id)
                    && let Some(res) = dev.resources.get_mut(&res_id)
                {
                    if let Some(sr) = res.subresources.first_mut() {
                        sr.km_alloc = h_alloc;
                    }
                    res.hrt_res = hrt_res as usize;
                    res.km_resource = h_km_res;
                    res.km_pitch = desc.row_pitch;
                    res.is_shared = is_shared;
                }
            });
        }
        drop(init_bytes);
    }
}

unsafe extern "win64" fn ddi_open_resource(
    hdev: *mut c_void,
    p_open: *const D3d10DdiArgOpenResource,
    hres: *mut c_void,
    hrt_res: *mut c_void,
) {
    let guard = SudGuard::enter();
    let Some(open) = (unsafe { p_open.as_ref() }) else {
        return;
    };
    let dev_id = unsafe { read_drv_id(hdev) };
    let res_id = alloc_id();

    let alloc_info = if open.num_allocations >= 1 && !open.p_open_allocation_info.is_null() {
        Some(unsafe { &*open.p_open_allocation_info })
    } else {
        None
    };
    let h_alloc = alloc_info.map_or(0, |a| a.h_allocation);

    // Decode resource geometry from either our GBSR resource private data (D3D11 shared texture)
    // or GBAL allocation private data (GDI/DWM standard allocation from nt_wddm.c).
    let parsed = if !open.p_private_driver_data.is_null()
        && open.private_driver_data_size as usize >= core::mem::size_of::<SharedResourceDesc>()
    {
        let desc =
            unsafe { ptr::read_unaligned(open.p_private_driver_data.cast::<SharedResourceDesc>()) };
        if desc.magic == GB_SHARED_RES_MAGIC && desc.version == GB_SHARED_RES_VERSION {
            Some((desc, desc.row_pitch))
        } else {
            None
        }
    } else {
        None
    }
    .or_else(|| {
        let ai = alloc_info?;
        if ai.p_private_driver_data.is_null() || ai.private_driver_data_size < 16 {
            return None;
        }
        let words = ai.p_private_driver_data.cast::<u32>();
        let magic = unsafe { ptr::read_unaligned(words) };
        if magic != GB_WDDM_ALLOC_MAGIC {
            return None;
        }
        let byte_size = unsafe { ptr::read_unaligned(words.add(1)) };
        let width = unsafe { ptr::read_unaligned(words.add(2)) }.clamp(1, 16384);
        let height = unsafe { ptr::read_unaligned(words.add(3)) }.clamp(1, 16384);
        let pitch = if ai.private_driver_data_size >= 20 {
            let p = unsafe { ptr::read_unaligned(words.add(4)) };
            if p != 0 { p } else { width.saturating_mul(4) }
        } else {
            width.saturating_mul(4)
        };
        let d3d_fmt = if ai.private_driver_data_size >= 24 {
            let f = unsafe { ptr::read_unaligned(words.add(5)) };
            if f != 0 { f } else { 21 }
        } else {
            21
        };
        let format = d3dddi_to_dxgi_format(d3d_fmt);
        let desc = SharedResourceDesc {
            magic: GB_SHARED_RES_MAGIC,
            version: GB_SHARED_RES_VERSION,
            dim: 3, // Texture2D
            format,
            width,
            height,
            depth: 1,
            mip_levels: 1,
            array_size: 1,
            sample_count: 1,
            usage: 0,
            bind_flags: 0x28, // SHADER_RESOURCE | RENDER_TARGET
            misc_flags: D3D10_DDI_RESOURCE_MISC_SHARED,
            byte_stride: 0,
            row_pitch: pitch,
            byte_size,
        };
        Some((desc, pitch))
    });

    if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        eprintln!(
            "[glassbone-d3d11] ddi_open_resource(dev=0x{dev_id:x}, res=0x{res_id:x}, num_allocs={}, h_alloc=0x{h_alloc:x}, h_km_res=0x{:x}, priv_sz={}, alloc_priv_sz={}, parsed={})",
            open.num_allocations,
            open.h_km_resource,
            open.private_driver_data_size,
            alloc_info.map_or(0, |a| a.private_driver_data_size),
            parsed.is_some()
        );
    }
    let Some((desc, km_pitch)) = parsed else {
        unsafe { write_drv_id(hres, 0) };
        return;
    };
    unsafe { write_drv_id(hres, res_id) };

    let dim = desc.dim;
    let width = desc.width.clamp(1, 16384);
    let height = desc.height.clamp(1, 16384);
    let depth = desc.depth.max(1);
    let mip_levels = desc.mip_levels.clamp(1, 16);
    let array_size = if dim == 1 || dim == 6 || dim == 4 {
        1
    } else if dim == 5 {
        desc.array_size.clamp(6, 64)
    } else {
        desc.array_size.clamp(1, 2048)
    };
    let sample_count = desc.sample_count.max(1);
    let fi = dxgi_format_to_gl(desc.format, desc.bind_flags);
    let is_buf = dim == 1 || dim == 6;
    let num_subres = if is_buf {
        1usize
    } else {
        (mip_levels as usize).saturating_mul(array_size as usize)
    };
    let mut subresources = Vec::with_capacity(num_subres);
    for sub_idx in 0..num_subres {
        let mip = if is_buf {
            0
        } else {
            (sub_idx as u32) % mip_levels
        };
        let (mw, mh, md) = if is_buf {
            (width, 1, 1)
        } else {
            (
                (width >> mip).max(1),
                (height >> mip).max(1),
                (depth >> mip).max(1),
            )
        };
        let (row_pitch, slice_pitch, byte_size) = if is_buf {
            (mw, mw, mw as usize)
        } else {
            fi.subresource_layout(mw, mh, md)
        };
        subresources.push(SubresourceData {
            width: mw,
            height: mh,
            depth: md,
            row_pitch,
            slice_pitch,
            data: vec![0u8; byte_size].into_boxed_slice(),
            dirty_cpu: true,
            dirty_km: false,
            gpu_written: false,
            km_alloc: if sub_idx == 0 { h_alloc } else { 0 },
        });
    }
    let km_res = if open.h_km_resource != 0 {
        open.h_km_resource
    } else {
        h_alloc
    };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            dev.resources.insert(
                res_id,
                D3d11Resource {
                    dim,
                    format: desc.format,
                    width,
                    height,
                    depth,
                    mip_levels,
                    array_size,
                    sample_count,
                    usage: desc.usage,
                    bind_flags: desc.bind_flags,
                    misc_flags: desc.misc_flags | D3D10_DDI_RESOURCE_MISC_SHARED,
                    byte_stride: desc.byte_stride,
                    subresources,
                    gl_buf: 0,
                    own_view: None,
                    view_copies: Vec::new(),
                    gl_tex: 0,
                    gl_target: GL_TEXTURE_2D,
                    gpu_written: false,
                    last_map_read_only: false,
                    hrt_res: hrt_res as usize,
                    km_resource: km_res,
                    km_pitch,
                    is_shared: h_alloc != 0,
                    opened_shared: h_alloc != 0,
                },
            );
        }
    });
    let _guard = pull_opened_shared_res(guard, dev_id, res_id);
}

impl D3d11Resource {
    fn delete_gl(&self, gl: &Gl11Backend) {
        unsafe {
            if self.gl_buf != 0 {
                (gl.delete_buffers)(1, &self.gl_buf);
            }
            for copy in &self.view_copies {
                (gl.delete_buffers)(1, &copy.gl_buf);
            }
            if self.gl_tex != 0 {
                (gl.delete_textures)(1, &self.gl_tex);
            }
        }
    }

    unsafe fn release_allocations(&self, callbacks: KmCallbacks) {
        if self.hrt_res != 0 && self.km_resource != 0 {
            unsafe { callbacks.free_resource(self.hrt_res) };
            return;
        }
        for sr in &self.subresources {
            unsafe { callbacks.free(sr.km_alloc) };
        }
    }
}

unsafe extern "win64" fn ddi_destroy_resource(hdev: *mut c_void, hres: *mut c_void) {
    let guard = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let res_id = unsafe { read_drv_id(hres) };
    let removed = with_umd11(|st| {
        let dev = st.devices.get_mut(&dev_id)?;
        let res = dev.resources.remove(&res_id)?;
        let callbacks = dev.callbacks;
        if (res.gl_buf != 0 || res.gl_tex != 0)
            && let Some(gl) = ensure_gl(st)
        {
            res.delete_gl(gl);
        }
        Some((res, callbacks))
    });
    if let Some((res, callbacks)) = removed {
        drop(guard);
        unsafe { res.release_allocations(callbacks) };
        // Rust storage must be freed with host syscalls enabled again.
        let _guard = SudGuard::enter();
        drop(res);
    }
}

unsafe extern "win64" fn ddi_resource_map(
    hdev: *mut c_void,
    hres: *mut c_void,
    subresource: u32,
    map_type: u32,
    _map_flags: u32,
    p_mapped: *mut u8,
) {
    let mut guard = SudGuard::enter();
    if p_mapped.is_null() {
        return;
    }
    let dev_id = unsafe { read_drv_id(hdev) };
    let res_id = unsafe { read_drv_id(hres) };
    // D3D10_DDI_MAP: 1=READ, 2=WRITE, 3=READWRITE, 4=WRITE_DISCARD, 5=WRITE_NOOVERWRITE
    let needs_readback = map_type == 1 || map_type == 3;
    let is_read_only = map_type == 1;
    if needs_readback {
        guard = pull_opened_shared_res(guard, dev_id, res_id);
    }
    let _g = guard;
    with_umd11(|st| {
        let gl_ptr = if needs_readback {
            ensure_gl(st).map(|g| g as *const Gl11Backend)
        } else {
            None
        };
        if let Some(dev) = st.devices.get_mut(&dev_id)
            && let Some(res) = dev.resources.get_mut(&res_id)
        {
            let sub_idx = res.subresource_index(subresource);
            if let Some(gp) = gl_ptr {
                readback_resource_from_gl(unsafe { &*gp }, res, sub_idx);
            }
            res.last_map_read_only = is_read_only;
            if let Some(sr) = res.subresources.get_mut(sub_idx) {
                let ptr_val = sr.data.as_mut_ptr() as usize;
                let row_pitch = sr.row_pitch;
                let depth_pitch = sr.slice_pitch;
                if !is_read_only {
                    sr.dirty_cpu = true;
                }
                unsafe {
                    *(p_mapped as *mut usize) = ptr_val;
                    *(p_mapped.add(8) as *mut u32) = row_pitch;
                    *(p_mapped.add(12) as *mut u32) = depth_pitch;
                }
            }
        }
    });
}

unsafe extern "win64" fn ddi_resource_unmap(
    hdev: *mut c_void,
    hres: *mut c_void,
    subresource: u32,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let res_id = unsafe { read_drv_id(hres) };
    with_umd11(|st| {
        let mut need_sync = false;
        if let Some(dev) = st.devices.get_mut(&dev_id)
            && let Some(res) = dev.resources.get_mut(&res_id)
            && !res.last_map_read_only
        {
            let sub_idx = res.subresource_index(subresource);
            if let Some(sr) = res.subresources.get_mut(sub_idx) {
                sr.dirty_cpu = true;
                sr.dirty_km = true;
                need_sync = true;
            }
        }
        if need_sync && let Some(gl) = ensure_gl(st) {
            let gl_ptr = gl as *const Gl11Backend;
            if let Some(dev) = st.devices.get_mut(&dev_id)
                && let Some(res) = dev.resources.get_mut(&res_id)
            {
                sync_resource_to_gl(unsafe { &*gl_ptr }, res);
            }
        }
    });
}

unsafe extern "win64" fn ddi_resource_update_subresource_up(
    hdev: *mut c_void,
    h_dst_res: *mut c_void,
    dst_subres: u32,
    p_dst_box: *const u32,
    p_sys_mem_up: *const u8,
    row_pitch: u32,
    depth_pitch: u32,
) {
    let _g = SudGuard::enter();
    if p_sys_mem_up.is_null() {
        return;
    }
    let dev_id = unsafe { read_drv_id(hdev) };
    let res_id = unsafe { read_drv_id(h_dst_res) };
    let box_opt = if !p_dst_box.is_null() {
        unsafe {
            Some([
                *p_dst_box,
                *p_dst_box.add(1),
                *p_dst_box.add(2),
                *p_dst_box.add(3),
                *p_dst_box.add(4),
                *p_dst_box.add(5),
            ])
        }
    } else {
        None
    };
    with_umd11(|st| {
        struct TexSubUpload {
            gl_tex: u32,
            gl_target: u32,
            mip: u32,
            slice: u32,
            rect: [u32; 6],
            fi: GlFormatInfo,
            packed: Vec<u8>,
        }
        let mut partial_gl_upload = false;
        let mut buf_sub: Option<(u32, isize, isize)> = None;
        let mut tex_sub: Option<TexSubUpload> = None;
        if let Some(dev) = st.devices.get_mut(&dev_id)
            && let Some(res) = dev.resources.get_mut(&res_id)
        {
            let is_buf = res.is_buffer();
            let fi = dxgi_format_to_gl(res.format, res.bind_flags);
            let (mip, slice) = res.split_subresource(dst_subres);
            let gl_buf = res.gl_buf;
            let gl_tex = res.gl_tex;
            let gl_target = res.gl_target;
            let sub_idx = res.subresource_index(dst_subres);
            let Some(sr) = res.subresources.get_mut(sub_idx) else {
                return;
            };
            if is_buf {
                let (start, len) = if let Some(b) = box_opt {
                    let l = b[0] as usize;
                    let r = b[3] as usize;
                    (l, r.saturating_sub(l))
                } else {
                    (0, sr.data.len())
                };
                let copy_n = len.min(sr.data.len().saturating_sub(start));
                if copy_n > 0 {
                    unsafe {
                        ptr::copy_nonoverlapping(
                            p_sys_mem_up,
                            sr.data.as_mut_ptr().add(start),
                            copy_n,
                        );
                    }
                    if box_opt.is_some() && gl_buf != 0 && !sr.dirty_cpu {
                        buf_sub = Some((gl_buf, start as isize, copy_n as isize));
                        partial_gl_upload = true;
                    }
                }
            } else {
                let (bx0, by0, bz0, bx1, by1, bz1) = if let Some(b) = box_opt {
                    (
                        b[0].min(sr.width),
                        b[1].min(sr.height),
                        b[2].min(sr.depth),
                        b[3].min(sr.width),
                        b[4].min(sr.height),
                        b[5].min(sr.depth),
                    )
                } else {
                    (0, 0, 0, sr.width, sr.height, sr.depth)
                };
                let dst_row = sr.row_pitch as usize;
                let dst_slice = sr.slice_pitch as usize;
                let (x_byte_off, copy_row_bytes, y_start, y_rows) = if fi.is_compressed {
                    let x0_blk = (bx0 / 4) as usize;
                    let w_blk = bx1.saturating_sub(bx0).div_ceil(4).max(1) as usize;
                    let y0_blk = (by0 / 4) as usize;
                    let h_blk = by1.saturating_sub(by0).div_ceil(4).max(1) as usize;
                    (
                        x0_blk * (fi.block_bytes as usize),
                        w_blk * (fi.block_bytes as usize),
                        y0_blk,
                        h_blk,
                    )
                } else {
                    let bpp = fi.bpp.max(1) as usize;
                    (
                        (bx0 as usize) * bpp,
                        (bx1.saturating_sub(bx0) as usize) * bpp,
                        by0 as usize,
                        by1.saturating_sub(by0) as usize,
                    )
                };
                let src_row = if row_pitch == 0 {
                    copy_row_bytes
                } else {
                    row_pitch as usize
                };
                let src_slice = if depth_pitch == 0 {
                    src_row.saturating_mul(y_rows.max(1))
                } else {
                    depth_pitch as usize
                };
                let z_count = bz1.saturating_sub(bz0).max(1) as usize;
                let direct_sub = box_opt.is_some()
                    && gl_tex != 0
                    && !sr.dirty_cpu
                    && bx1 > bx0
                    && by1 > by0
                    && !matches!(
                        gl_target,
                        GL_TEXTURE_2D_MULTISAMPLE | GL_TEXTURE_2D_MULTISAMPLE_ARRAY
                    );
                let mut packed = if direct_sub {
                    Vec::with_capacity(copy_row_bytes * y_rows * z_count)
                } else {
                    Vec::new()
                };
                for z in 0..z_count {
                    for y in 0..y_rows {
                        let dst_off =
                            (bz0 as usize + z) * dst_slice + (y_start + y) * dst_row + x_byte_off;
                        let src_off = z * src_slice + y * src_row;
                        let n = copy_row_bytes.min(sr.data.len().saturating_sub(dst_off));
                        if n > 0 {
                            unsafe {
                                ptr::copy_nonoverlapping(
                                    p_sys_mem_up.add(src_off),
                                    sr.data.as_mut_ptr().add(dst_off),
                                    n,
                                );
                            }
                            if direct_sub {
                                packed.extend_from_slice(&sr.data[dst_off..dst_off + n]);
                            }
                        }
                    }
                }
                if direct_sub && !packed.is_empty() {
                    tex_sub = Some(TexSubUpload {
                        gl_tex,
                        gl_target,
                        mip,
                        slice,
                        rect: [bx0, by0, bz0, bx1 - bx0, by1 - by0, z_count as u32],
                        fi,
                        packed,
                    });
                    partial_gl_upload = true;
                }
            }
            sr.dirty_km = true;
            if !partial_gl_upload {
                sr.dirty_cpu = true;
                sr.gpu_written = false;
                res.gpu_written = res.subresources.iter().any(|s| s.gpu_written);
            }
        }
        if partial_gl_upload && let Some(gl) = ensure_gl(st) {
            let gl_ptr = gl as *const Gl11Backend;
            let gl_ref = unsafe { &*gl_ptr };
            if let Some((gl_buf, start, len)) = buf_sub
                && let Some(dev) = st.devices.get(&dev_id)
                && let Some(res) = dev.resources.get(&res_id)
                && let Some(sr) = res.subresources.first()
            {
                unsafe {
                    (gl_ref.bind_buffer)(GL_COPY_WRITE_BUFFER, gl_buf);
                    (gl_ref.buffer_sub_data)(
                        GL_COPY_WRITE_BUFFER,
                        start,
                        len,
                        sr.data.as_ptr().add(start as usize) as *const c_void,
                    );
                }
            } else if let Some(TexSubUpload {
                gl_tex,
                gl_target,
                mip,
                slice,
                rect,
                fi,
                packed,
            }) = tex_sub
            {
                let [x, y, z, w, h, d] = rect;
                let p = packed.as_ptr() as *const c_void;
                let sz = packed.len() as i32;
                unsafe {
                    (gl_ref.bind_texture)(gl_target, gl_tex);
                    (gl_ref.pixel_store_i)(GL_UNPACK_ALIGNMENT, 1);
                    (gl_ref.pixel_store_i)(GL_UNPACK_ROW_LENGTH, 0);
                    match gl_target {
                        GL_TEXTURE_1D => {
                            (gl_ref.tex_sub_image_1d)(
                                GL_TEXTURE_1D,
                                mip as i32,
                                x as i32,
                                w as i32,
                                fi.format,
                                fi.ty,
                                p,
                            );
                        }
                        GL_TEXTURE_1D_ARRAY => {
                            (gl_ref.tex_sub_image_2d)(
                                GL_TEXTURE_1D_ARRAY,
                                mip as i32,
                                x as i32,
                                slice as i32,
                                w as i32,
                                1,
                                fi.format,
                                fi.ty,
                                p,
                            );
                        }
                        GL_TEXTURE_CUBE_MAP => {
                            let face = GL_TEXTURE_CUBE_MAP_POSITIVE_X + (slice % 6);
                            if fi.is_compressed {
                                (gl_ref.compressed_tex_sub_image_2d)(
                                    face,
                                    mip as i32,
                                    x as i32,
                                    y as i32,
                                    w as i32,
                                    h as i32,
                                    fi.internal,
                                    sz,
                                    p,
                                );
                            } else {
                                (gl_ref.tex_sub_image_2d)(
                                    face, mip as i32, x as i32, y as i32, w as i32, h as i32,
                                    fi.format, fi.ty, p,
                                );
                            }
                        }
                        GL_TEXTURE_2D_ARRAY | GL_TEXTURE_CUBE_MAP_ARRAY => {
                            if fi.is_compressed {
                                (gl_ref.compressed_tex_sub_image_3d)(
                                    gl_target,
                                    mip as i32,
                                    x as i32,
                                    y as i32,
                                    slice as i32,
                                    w as i32,
                                    h as i32,
                                    1,
                                    fi.internal,
                                    sz,
                                    p,
                                );
                            } else {
                                (gl_ref.tex_sub_image_3d)(
                                    gl_target,
                                    mip as i32,
                                    x as i32,
                                    y as i32,
                                    slice as i32,
                                    w as i32,
                                    h as i32,
                                    1,
                                    fi.format,
                                    fi.ty,
                                    p,
                                );
                            }
                        }
                        GL_TEXTURE_3D => {
                            if fi.is_compressed {
                                (gl_ref.compressed_tex_sub_image_3d)(
                                    GL_TEXTURE_3D,
                                    mip as i32,
                                    x as i32,
                                    y as i32,
                                    z as i32,
                                    w as i32,
                                    h as i32,
                                    d as i32,
                                    fi.internal,
                                    sz,
                                    p,
                                );
                            } else {
                                (gl_ref.tex_sub_image_3d)(
                                    GL_TEXTURE_3D,
                                    mip as i32,
                                    x as i32,
                                    y as i32,
                                    z as i32,
                                    w as i32,
                                    h as i32,
                                    d as i32,
                                    fi.format,
                                    fi.ty,
                                    p,
                                );
                            }
                        }
                        _ => {
                            if fi.is_compressed {
                                (gl_ref.compressed_tex_sub_image_2d)(
                                    GL_TEXTURE_2D,
                                    mip as i32,
                                    x as i32,
                                    y as i32,
                                    w as i32,
                                    h as i32,
                                    fi.internal,
                                    sz,
                                    p,
                                );
                            } else {
                                (gl_ref.tex_sub_image_2d)(
                                    GL_TEXTURE_2D,
                                    mip as i32,
                                    x as i32,
                                    y as i32,
                                    w as i32,
                                    h as i32,
                                    fi.format,
                                    fi.ty,
                                    p,
                                );
                            }
                        }
                    }
                }
            }
        }
    });
}

unsafe extern "win64" fn ddi_resource_copy(
    hdev: *mut c_void,
    h_dst: *mut c_void,
    h_src: *mut c_void,
) {
    let guard = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let dst_id = unsafe { read_drv_id(h_dst) };
    let src_id = unsafe { read_drv_id(h_src) };
    if dst_id == 0 || src_id == 0 || dst_id == src_id {
        return;
    }
    static COPY_LOG: AtomicU64 = AtomicU64::new(0);
    if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
        && COPY_LOG.fetch_add(1, Ordering::Relaxed) < 30
    {
        eprintln!(
            "[glassbone-d3d11] ddi_resource_copy(dev=0x{dev_id:x}, dst=0x{dst_id:x}, src=0x{src_id:x})"
        );
    }
    let _g = pull_opened_shared_res(guard, dev_id, src_id);
    with_umd11(|st| {
        let Some(gl) = ensure_gl(st) else {
            return;
        };
        let gl_ptr = gl as *const Gl11Backend;
        let gl_ref = unsafe { &*gl_ptr };
        let Some(dev) = st.devices.get_mut(&dev_id) else {
            return;
        };
        if dev.predication_skip {
            return;
        }
        let src_info = dev.resources.get_mut(&src_id).map(|r| {
            sync_resource_to_gl(gl_ref, r);
            (
                r.is_buffer(),
                r.gl_buf,
                r.gl_tex,
                r.gl_target,
                r.width,
                r.height,
                r.depth,
                r.mip_levels,
                r.array_size,
                r.subresources.first().map(|s| s.data.len()).unwrap_or(0),
            )
        });
        let dst_info = dev.resources.get_mut(&dst_id).map(|r| {
            sync_resource_to_gl(gl_ref, r);
            r.mark_all_gpu_written();
            (
                r.is_buffer(),
                r.gl_buf,
                r.gl_tex,
                r.gl_target,
                r.width,
                r.height,
                r.depth,
                r.mip_levels,
                r.array_size,
                r.subresources.first().map(|s| s.data.len()).unwrap_or(0),
            )
        });
        if let (Some(s), Some(d)) = (src_info, dst_info) {
            if s.0 && d.0 && s.1 != 0 && d.1 != 0 {
                let sz = s.9.min(d.9) as isize;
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
            } else if !s.0 && !d.0 && s.2 != 0 && d.2 != 0 {
                let mips = s.7.min(d.7).max(1);
                let slices = s.8.min(d.8).max(1);
                let depth = if s.3 == GL_TEXTURE_3D {
                    s.6.min(d.6).max(1)
                } else {
                    slices
                };
                for mip in 0..mips {
                    let mw = (s.4 >> mip).min(d.4 >> mip).max(1) as i32;
                    let mh = (s.5 >> mip).min(d.5 >> mip).max(1) as i32;
                    let md = if s.3 == GL_TEXTURE_3D {
                        (depth >> mip).max(1) as i32
                    } else {
                        depth as i32
                    };
                    unsafe {
                        (gl_ref.copy_image_sub_data)(
                            s.2, s.3, mip as i32, 0, 0, 0, d.2, d.3, mip as i32, 0, 0, 0, mw, mh,
                            md,
                        );
                    }
                }
            }
        }
    });
}

unsafe extern "win64" fn ddi_resource_copy_region(
    hdev: *mut c_void,
    h_dst: *mut c_void,
    dst_subres: u32,
    dst_x: u32,
    dst_y: u32,
    dst_z: u32,
    h_src: *mut c_void,
    src_subres: u32,
    p_src_box: *const u32,
) {
    let guard = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let dst_id = unsafe { read_drv_id(h_dst) };
    let src_id = unsafe { read_drv_id(h_src) };
    if dst_id == 0 || src_id == 0 {
        return;
    }
    static COPYR_LOG: AtomicU64 = AtomicU64::new(0);
    if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
        && COPYR_LOG.fetch_add(1, Ordering::Relaxed) < 30
    {
        eprintln!(
            "[glassbone-d3d11] ddi_resource_copy_region(dev=0x{dev_id:x}, dst=0x{dst_id:x}, src=0x{src_id:x})"
        );
    }
    let _g = pull_opened_shared_res(guard, dev_id, src_id);
    let src_box = if !p_src_box.is_null() {
        unsafe {
            Some([
                *p_src_box,
                *p_src_box.add(1),
                *p_src_box.add(2),
                *p_src_box.add(3),
                *p_src_box.add(4),
                *p_src_box.add(5),
            ])
        }
    } else {
        None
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
        if dev.predication_skip {
            return;
        }
        let src_meta = dev.resources.get_mut(&src_id).map(|r| {
            sync_resource_to_gl(gl_ref, r);
            let (mip, slice) = r.split_subresource(src_subres);
            let s_idx = r.subresource_index(src_subres);
            let (sw, sh, sd, slen) = r
                .subresources
                .get(s_idx)
                .map(|s| (s.width, s.height, s.depth, s.data.len()))
                .unwrap_or((r.width, r.height, r.depth, 0));
            (
                r.is_buffer(),
                r.gl_buf,
                r.gl_tex,
                r.gl_target,
                mip,
                slice,
                sw,
                sh,
                sd,
                slen,
            )
        });
        let dst_meta = dev.resources.get_mut(&dst_id).map(|r| {
            sync_resource_to_gl(gl_ref, r);
            r.mark_subresource_gpu_written(dst_subres);
            let (mip, slice) = r.split_subresource(dst_subres);
            let d_idx = r.subresource_index(dst_subres);
            let (dw, dh, dd, dlen) = r
                .subresources
                .get(d_idx)
                .map(|s| (s.width, s.height, s.depth, s.data.len()))
                .unwrap_or((r.width, r.height, r.depth, 0));
            (
                r.is_buffer(),
                r.gl_buf,
                r.gl_tex,
                r.gl_target,
                mip,
                slice,
                dw,
                dh,
                dd,
                dlen,
            )
        });
        let (Some(s), Some(d)) = (src_meta, dst_meta) else {
            return;
        };
        if s.0 && d.0 && s.1 != 0 && d.1 != 0 {
            let (sx, len) = if let Some(b) = src_box {
                (b[0] as usize, b[3].saturating_sub(b[0]) as usize)
            } else {
                (0, s.9)
            };
            let dx = dst_x as usize;
            let copy_n = len.min(s.9.saturating_sub(sx)).min(d.9.saturating_sub(dx));
            if copy_n > 0 {
                unsafe {
                    (gl_ref.bind_buffer)(GL_COPY_READ_BUFFER, s.1);
                    (gl_ref.bind_buffer)(GL_COPY_WRITE_BUFFER, d.1);
                    (gl_ref.copy_buffer_sub_data)(
                        GL_COPY_READ_BUFFER,
                        GL_COPY_WRITE_BUFFER,
                        sx as isize,
                        dx as isize,
                        copy_n as isize,
                    );
                }
            }
        } else if !s.0 && !d.0 && s.2 != 0 && d.2 != 0 {
            let (sx, sy, sz, cw, ch, cd) = if let Some(b) = src_box {
                (
                    b[0] as i32,
                    b[1] as i32,
                    b[2] as i32,
                    b[3].saturating_sub(b[0]).max(1) as i32,
                    b[4].saturating_sub(b[1]).max(1) as i32,
                    b[5].saturating_sub(b[2]).max(1) as i32,
                )
            } else {
                (
                    0,
                    0,
                    0,
                    s.6.max(1) as i32,
                    s.7.max(1) as i32,
                    s.8.max(1) as i32,
                )
            };
            let src_z = if matches!(
                s.3,
                GL_TEXTURE_2D_ARRAY | GL_TEXTURE_CUBE_MAP | GL_TEXTURE_CUBE_MAP_ARRAY
            ) {
                s.5 as i32
            } else {
                sz
            };
            let dst_z_eff = if matches!(
                d.3,
                GL_TEXTURE_2D_ARRAY | GL_TEXTURE_CUBE_MAP | GL_TEXTURE_CUBE_MAP_ARRAY
            ) {
                d.5 as i32
            } else {
                dst_z as i32
            };
            let cw = cw.min((d.6 as i32 - dst_x as i32).max(0));
            let ch = ch.min((d.7 as i32 - dst_y as i32).max(0));
            if cw > 0 && ch > 0 && cd > 0 {
                unsafe {
                    (gl_ref.copy_image_sub_data)(
                        s.2,
                        s.3,
                        s.4 as i32,
                        sx,
                        sy,
                        src_z,
                        d.2,
                        d.3,
                        d.4 as i32,
                        dst_x as i32,
                        dst_y as i32,
                        dst_z_eff,
                        cw,
                        ch,
                        cd,
                    );
                }
            }
        }
    });
}

unsafe extern "win64" fn ddi_resolve_subresource(
    hdev: *mut c_void,
    h_dst: *mut c_void,
    dst_subres: u32,
    h_src: *mut c_void,
    src_subres: u32,
    _resolve_format: u32,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let dst_id = unsafe { read_drv_id(h_dst) };
    let src_id = unsafe { read_drv_id(h_src) };
    if dst_id == 0 || src_id == 0 || dst_id == src_id {
        return;
    }
    static RES_LOG: AtomicU64 = AtomicU64::new(0);
    if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
        && RES_LOG.fetch_add(1, Ordering::Relaxed) < 30
    {
        eprintln!(
            "[glassbone-d3d11] ddi_resolve_subresource(dev=0x{dev_id:x}, dst=0x{dst_id:x}, src=0x{src_id:x})"
        );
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
        if dev.predication_skip {
            return;
        }
        let src_info = dev.resources.get_mut(&src_id).map(|r| {
            sync_resource_to_gl(gl_ref, r);
            let (mip, slice) = r.split_subresource(src_subres);
            let fi = dxgi_format_to_gl(r.format, r.bind_flags);
            (
                r.gl_tex,
                r.gl_target,
                (r.width >> mip).max(1),
                (r.height >> mip).max(1),
                mip,
                slice,
                fi,
            )
        });
        let dst_info = dev.resources.get_mut(&dst_id).map(|r| {
            sync_resource_to_gl(gl_ref, r);
            r.mark_subresource_gpu_written(dst_subres);
            let (mip, slice) = r.split_subresource(dst_subres);
            (
                r.gl_tex,
                r.gl_target,
                (r.width >> mip).max(1),
                (r.height >> mip).max(1),
                mip,
                slice,
            )
        });
        if let (
            Some((stex, stgt, sw, sh, smip, sslice, sfi)),
            Some((dtex, dtgt, dw, dh, dmip, dslice)),
        ) = (src_info, dst_info)
            && stex != 0
            && dtex != 0
        {
            let (att, mask, filter) = if sfi.is_depth {
                let m = if sfi.has_stencil {
                    GL_DEPTH_BUFFER_BIT | GL_STENCIL_BUFFER_BIT
                } else {
                    GL_DEPTH_BUFFER_BIT
                };
                let a = if sfi.has_stencil {
                    GL_DEPTH_STENCIL_ATTACHMENT
                } else {
                    GL_DEPTH_ATTACHMENT
                };
                (a, m, GL_NEAREST as u32)
            } else {
                let f = if sfi.is_integer
                    || matches!(
                        stgt,
                        GL_TEXTURE_2D_MULTISAMPLE | GL_TEXTURE_2D_MULTISAMPLE_ARRAY
                    )
                    || (sw == dw && sh == dh)
                {
                    GL_NEAREST as u32
                } else {
                    GL_LINEAR as u32
                };
                (GL_COLOR_ATTACHMENT0, GL_COLOR_BUFFER_BIT, f)
            };
            let attach_raw = |fbo_tgt: u32, tex: u32, tgt: u32, mip: u32, sl: u32| unsafe {
                if matches!(
                    tgt,
                    GL_TEXTURE_1D_ARRAY
                        | GL_TEXTURE_2D_ARRAY
                        | GL_TEXTURE_3D
                        | GL_TEXTURE_CUBE_MAP_ARRAY
                        | GL_TEXTURE_2D_MULTISAMPLE_ARRAY
                ) {
                    (gl_ref.fbo_tex_layer)(fbo_tgt, att, tex, mip as i32, sl as i32);
                } else if tgt == GL_TEXTURE_CUBE_MAP {
                    (gl_ref.fbo_tex_2d)(
                        fbo_tgt,
                        att,
                        GL_TEXTURE_CUBE_MAP_POSITIVE_X + (sl % 6),
                        tex,
                        mip as i32,
                    );
                } else if tgt == GL_TEXTURE_2D_MULTISAMPLE {
                    (gl_ref.fbo_tex_2d)(fbo_tgt, att, GL_TEXTURE_2D_MULTISAMPLE, tex, 0);
                } else {
                    (gl_ref.fbo_tex_2d)(fbo_tgt, att, GL_TEXTURE_2D, tex, mip as i32);
                }
            };
            bind_side_fbo(gl_ref, GL_READ_FRAMEBUFFER, sfi.is_depth);
            bind_side_fbo(gl_ref, GL_DRAW_FRAMEBUFFER, sfi.is_depth);
            unsafe {
                attach_raw(GL_READ_FRAMEBUFFER, stex, stgt, smip, sslice);
                attach_raw(GL_DRAW_FRAMEBUFFER, dtex, dtgt, dmip, dslice);
                (gl_ref.disable)(GL_SCISSOR_TEST);
                (gl_ref.blit_fbo)(
                    0, 0, sw as i32, sh as i32, 0, 0, dw as i32, dh as i32, mask, filter,
                );
            }
        }
    });
}

/* ---------------- Views (RTV, DSV, SRV, UAV) ---------------- */

#[derive(Clone, Copy, PartialEq, Eq)]
enum ViewKind {
    Srv,
    Rtv,
    Dsv,
    Uav,
}

unsafe fn parse_view_desc(p: *const u8, kind: ViewKind) -> Option<D3d11View> {
    if p.is_null() {
        return None;
    }
    unsafe {
        let h_res = *(p as *const *const c_void);
        let format = *(p.add(8) as *const u32);
        let dim = *(p.add(12) as *const u32);
        let (mip_slice, mip_levels, first_slice, num_slices, flags) = match kind {
            ViewKind::Dsv => {
                // D3D11DDIARG_CREATEDEPTHSTENCILVIEW (x64):
                // +16 Flags, +20 MipSlice, +24 FirstArraySlice, +28 ArraySize
                let flags = *(p.add(16) as *const u32);
                let mip_slice = *(p.add(20) as *const u32);
                let first_slice = *(p.add(24) as *const u32);
                let num_slices = *(p.add(28) as *const u32);
                (mip_slice, 1, first_slice, num_slices, flags)
            }
            ViewKind::Srv => {
                let f0 = *(p.add(16) as *const u32);
                let f1 = *(p.add(20) as *const u32);
                let f2 = *(p.add(24) as *const u32);
                let f3 = *(p.add(28) as *const u32);
                match dim {
                    // Buffer / BufferEx: +16 FirstElement, +20 NumElements, +24 Flags
                    1 | 6 => (0, 1, f0, f1, f2),
                    // Tex3D: +16 MostDetailedMip, +20 MipLevels
                    4 => (f0, f1, 0, 1, 0),
                    // TexCube / TexCubeArray: +16 MostDetailedMip, +20 MipLevels, +24 First2DArrayFace, +28 NumCubes
                    5 => (f0, f1, f2, f3.saturating_mul(6), 0),
                    // Tex1D / Tex2D / Array: +16 MostDetailedMip, +20 FirstArraySlice, +24 MipLevels, +28 ArraySize
                    _ => (f0, f2, f1, f3, 0),
                }
            }
            ViewKind::Rtv | ViewKind::Uav => {
                let f0 = *(p.add(16) as *const u32);
                let f1 = *(p.add(20) as *const u32);
                let f2 = *(p.add(24) as *const u32);
                if dim == 1 || dim == 6 {
                    // Buffer / BufferEx: +16 FirstElement, +20 NumElements, +24 Flags
                    (0, 1, f0, f1, f2)
                } else {
                    // Tex1D/2D/3D RTV/UAV: +16 MipSlice, +20 FirstArraySlice/FirstW, +24 ArraySize/WSize
                    (f0, 1, f1, f2, 0)
                }
            }
        };
        Some(D3d11View {
            res_id: read_drv_id(h_res),
            format,
            dim,
            mip_slice,
            mip_levels,
            first_slice,
            num_slices,
            flags,
            tbo_tex: 0,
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
    if let Some(view) = unsafe { parse_view_desc(p_desc, ViewKind::Rtv) } {
        let (v_res, v_fmt) = (view.res_id, view.format);
        let rtv_cnt = with_umd11(|st| {
            if let Some(dev) = st.devices.get_mut(&dev_id) {
                dev.rtvs.insert(id, view);
                dev.rtvs.len()
            } else {
                0
            }
        });
        if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
            eprintln!(
                "[glassbone-d3d11] ddi_create_rtv(dev=0x{dev_id:x}, id=0x{id:x}, res=0x{v_res:x}, fmt={v_fmt}, rtv_cnt={rtv_cnt})"
            );
        }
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
    if let Some(view) = unsafe { parse_view_desc(p_desc, ViewKind::Dsv) } {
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
    if let Some(view) = unsafe { parse_view_desc(p_desc, ViewKind::Srv) } {
        let (v_res, v_fmt) = (view.res_id, view.format);
        let srv_cnt = with_umd11(|st| {
            if let Some(dev) = st.devices.get_mut(&dev_id) {
                dev.srvs.insert(id, view);
                dev.srvs.len()
            } else {
                0
            }
        });
        if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
            eprintln!(
                "[glassbone-d3d11] ddi_create_srv(dev=0x{dev_id:x}, id=0x{id:x}, res=0x{v_res:x}, fmt={v_fmt}, srv_cnt={srv_cnt})"
            );
        }
    }
}

unsafe extern "win64" fn ddi_destroy_srv(hdev: *mut c_void, hsrv: *mut c_void) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let id = unsafe { read_drv_id(hsrv) };
    with_umd11(|st| {
        let tbo = st
            .devices
            .get_mut(&dev_id)
            .and_then(|d| d.srvs.remove(&id))
            .map(|v| v.tbo_tex)
            .unwrap_or(0);
        if tbo != 0
            && let Some(gl) = ensure_gl(st)
        {
            unsafe { (gl.delete_textures)(1, &tbo) };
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
    if let Some(view) = unsafe { parse_view_desc(p_desc, ViewKind::Uav) } {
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
        let tbo = st
            .devices
            .get_mut(&dev_id)
            .and_then(|d| d.uavs.remove(&id))
            .map(|v| v.tbo_tex)
            .unwrap_or(0);
        if tbo != 0
            && let Some(gl) = ensure_gl(st)
        {
            unsafe { (gl.delete_textures)(1, &tbo) };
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
            // D3D10_1_DDI_BLEND_DESC:
            // +0 AlphaToCoverageEnable, +4 IndependentBlendEnable, +8 RenderTarget[8] (32B each)
            let alpha_to_coverage = *(p_desc as *const u32) != 0;
            let independent_blend = *(p_desc.add(4) as *const u32) != 0;
            let mut rts = [RtBlendDesc::default(); 8];
            for (i, slot) in rts.iter_mut().enumerate() {
                let rt = p_desc.add(8 + i * 32);
                *slot = RtBlendDesc {
                    enable: *(rt as *const u32) != 0,
                    logic_op_enable: false,
                    src_color: *(rt.add(4) as *const u32),
                    dst_color: *(rt.add(8) as *const u32),
                    op_color: *(rt.add(12) as *const u32),
                    src_alpha: *(rt.add(16) as *const u32),
                    dst_alpha: *(rt.add(20) as *const u32),
                    op_alpha: *(rt.add(24) as *const u32),
                    logic_op: 4,
                    write_mask: *rt.add(28),
                };
            }
            BlendStateDesc {
                alpha_to_coverage,
                independent_blend,
                rts,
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

fn bind_constant_buffer(gl: &Gl11Backend, binding: u32, res: &D3d11Resource, range: (u32, u32)) {
    let (first_const, num_consts) = range;
    let buf_len = res
        .subresources
        .first()
        .map_or(res.width as usize, |s| s.data.len());
    if (first_const != 0 || num_consts != 0) && buf_len > 0 {
        let byte_off = (first_const as usize).saturating_mul(16);
        let req_len = if num_consts != 0 {
            (num_consts as usize).saturating_mul(16)
        } else {
            buf_len.saturating_sub(byte_off)
        };
        if byte_off < buf_len {
            let byte_len = req_len.min(buf_len - byte_off);
            if byte_len > 0 {
                unsafe {
                    (gl.bind_buffer_range)(
                        GL_UNIFORM_BUFFER,
                        binding,
                        res.gl_buf,
                        byte_off as isize,
                        byte_len as isize,
                    );
                }
                return;
            }
        }
    }
    unsafe { (gl.bind_buffer_base)(GL_UNIFORM_BUFFER, binding, res.gl_buf) };
}

unsafe extern "win64" fn ddi_create_blend_state_11_1(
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
            // D3D11_1_DDI_BLEND_DESC:
            // +0 AlphaToCoverageEnable, +4 IndependentBlendEnable, +8 RenderTarget[8] (40B each)
            let alpha_to_coverage = *(p_desc as *const u32) != 0;
            let independent_blend = *(p_desc.add(4) as *const u32) != 0;
            let mut rts = [RtBlendDesc::default(); 8];
            for (i, slot) in rts.iter_mut().enumerate() {
                let rt = p_desc.add(8 + i * 40);
                *slot = RtBlendDesc {
                    enable: *(rt as *const u32) != 0,
                    logic_op_enable: *(rt.add(4) as *const u32) != 0,
                    src_color: *(rt.add(8) as *const u32),
                    dst_color: *(rt.add(12) as *const u32),
                    op_color: *(rt.add(16) as *const u32),
                    src_alpha: *(rt.add(20) as *const u32),
                    dst_alpha: *(rt.add(24) as *const u32),
                    op_alpha: *(rt.add(28) as *const u32),
                    logic_op: *(rt.add(32) as *const u32),
                    write_mask: *rt.add(36),
                };
            }
            BlendStateDesc {
                alpha_to_coverage,
                independent_blend,
                rts,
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
            // D3D10_DDI_DEPTH_STENCIL_DESC:
            // +0 DepthEnable, +4 DepthWriteMask, +8 DepthFunc, +12 StencilEnable,
            // +16 FrontEnable, +20 BackEnable, +24 StencilReadMask(u8), +25 StencilWriteMask(u8),
            // +28 FrontFace{Fail, DepthFail, Pass, Func}, +44 BackFace{Fail, DepthFail, Pass, Func}
            let pb = p_desc as *const u8;
            let front_en = *p_desc.add(4) != 0;
            let back_en = *p_desc.add(5) != 0;
            let read_mask = *pb.add(24);
            let write_mask = *pb.add(25);
            DepthStencilStateDesc {
                depth_enable: *p_desc != 0,
                depth_write: *p_desc.add(1) != 0,
                depth_func: *p_desc.add(2),
                stencil_enable: *p_desc.add(3) != 0,
                stencil_read_mask: read_mask,
                stencil_write_mask: write_mask,
                front_fail: if front_en { *p_desc.add(7) } else { 1 },
                front_depth_fail: if front_en { *p_desc.add(8) } else { 1 },
                front_pass: if front_en { *p_desc.add(9) } else { 1 },
                front_func: if front_en { *p_desc.add(10) } else { 8 },
                back_fail: if back_en { *p_desc.add(11) } else { 1 },
                back_depth_fail: if back_en { *p_desc.add(12) } else { 1 },
                back_pass: if back_en { *p_desc.add(13) } else { 1 },
                back_func: if back_en { *p_desc.add(14) } else { 8 },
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
                depth_bias: *p_desc.add(3) as i32,
                slope_scaled_depth_bias: f32::from_bits(*p_desc.add(5)),
                depth_clip_enable: *p_desc.add(6) != 0,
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
    let (filter, addr_u, addr_v, addr_w, lod_bias, max_aniso, cmp_func, border, min_lod, max_lod) =
        if !p_desc.is_null() {
            unsafe {
                // D3D10_DDI_SAMPLER_DESC:
                // +0 Filter, +4 AddrU, +8 AddrV, +12 AddrW, +16 MipLODBias(f32),
                // +20 MaxAnisotropy(u32), +24 ComparisonFunc, +28 BorderColor[4],
                // +44 MinLOD(f32), +48 MaxLOD(f32)
                let b = p_desc.add(7) as *const f32;
                (
                    *p_desc,
                    *p_desc.add(1),
                    *p_desc.add(2),
                    *p_desc.add(3),
                    f32::from_bits(*p_desc.add(4)),
                    *p_desc.add(5),
                    *p_desc.add(6),
                    [*b, *b.add(1), *b.add(2), *b.add(3)],
                    f32::from_bits(*p_desc.add(11)),
                    f32::from_bits(*p_desc.add(12)),
                )
            }
        } else {
            (0x15, 3, 3, 3, 0.0, 1, 1, [0.0; 4], -1000.0, 1000.0)
        };
    with_umd11(|st| {
        let mut gl_samp = 0u32;
        if let Some(gl) = ensure_gl(st) {
            unsafe {
                (gl.gen_samplers)(1, &mut gl_samp);
                let is_aniso = (filter & 0x40) != 0;
                let min_linear = (filter & 0x10) != 0 || is_aniso;
                let mag_linear = (filter & 0x04) != 0 || is_aniso;
                let mip_linear = (filter & 0x01) != 0 || is_aniso;
                let min_filter = match (min_linear, mip_linear) {
                    (true, true) => GL_LINEAR_MIPMAP_LINEAR,
                    (true, false) => 0x2701, // GL_LINEAR_MIPMAP_NEAREST
                    (false, true) => 0x2702, // GL_NEAREST_MIPMAP_LINEAR
                    (false, false) => GL_NEAREST_MIPMAP_NEAREST,
                };
                (gl.sampler_param_i)(gl_samp, GL_TEXTURE_MIN_FILTER, min_filter);
                (gl.sampler_param_i)(
                    gl_samp,
                    GL_TEXTURE_MAG_FILTER,
                    if mag_linear { GL_LINEAR } else { GL_NEAREST },
                );
                (gl.sampler_param_i)(gl_samp, GL_TEXTURE_WRAP_S, d3d11_addr_to_gl(addr_u));
                (gl.sampler_param_i)(gl_samp, GL_TEXTURE_WRAP_T, d3d11_addr_to_gl(addr_v));
                (gl.sampler_param_i)(gl_samp, GL_TEXTURE_WRAP_R, d3d11_addr_to_gl(addr_w));
                (gl.sampler_param_fv)(gl_samp, GL_TEXTURE_BORDER_COLOR, border.as_ptr());
                if lod_bias.is_finite() {
                    (gl.sampler_param_f)(gl_samp, GL_TEXTURE_LOD_BIAS, lod_bias.clamp(-16.0, 16.0));
                }
                if min_lod.is_finite() {
                    (gl.sampler_param_f)(
                        gl_samp,
                        GL_TEXTURE_MIN_LOD,
                        min_lod.clamp(-1000.0, 1000.0),
                    );
                }
                if max_lod.is_finite() {
                    (gl.sampler_param_f)(
                        gl_samp,
                        GL_TEXTURE_MAX_LOD,
                        max_lod.clamp(-1000.0, 1000.0),
                    );
                }
                if is_aniso && max_aniso > 1 {
                    (gl.sampler_param_f)(
                        gl_samp,
                        GL_TEXTURE_MAX_ANISOTROPY,
                        (max_aniso.clamp(1, 16)) as f32,
                    );
                }
                // D3D11 comparison filters set bit 0x80
                if (filter & 0x80) != 0 {
                    (gl.sampler_param_i)(
                        gl_samp,
                        GL_TEXTURE_COMPARE_MODE,
                        GL_COMPARE_REF_TO_TEXTURE,
                    );
                    (gl.sampler_param_i)(
                        gl_samp,
                        GL_TEXTURE_COMPARE_FUNC,
                        d3d11_cmp_to_gl(cmp_func) as i32,
                    );
                }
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
    entry_stride: usize,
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
            let e = unsafe { ptr_arr.add(i * entry_stride) };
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
    entry_stride: usize,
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
            let (inputs, outputs) = parse_ddi_stage_signatures(p_sigs, entry_stride);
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
    unsafe { compile_ddi_shader(hdev, p_code, hshader, p_sigs, 12) };
}

unsafe extern "win64" fn ddi_create_vertex_shader_11_1(
    hdev: *mut c_void,
    p_code: *const u32,
    hshader: *mut c_void,
    _hrt: *mut c_void,
    p_sigs: *const u8,
) {
    let _g = SudGuard::enter();
    unsafe { compile_ddi_shader(hdev, p_code, hshader, p_sigs, 20) };
}

unsafe extern "win64" fn ddi_create_pixel_shader(
    hdev: *mut c_void,
    p_code: *const u32,
    hshader: *mut c_void,
    _hrt: *mut c_void,
    p_sigs: *const u8,
) {
    let _g = SudGuard::enter();
    unsafe { compile_ddi_shader(hdev, p_code, hshader, p_sigs, 12) };
}

unsafe extern "win64" fn ddi_create_pixel_shader_11_1(
    hdev: *mut c_void,
    p_code: *const u32,
    hshader: *mut c_void,
    _hrt: *mut c_void,
    p_sigs: *const u8,
) {
    let _g = SudGuard::enter();
    unsafe { compile_ddi_shader(hdev, p_code, hshader, p_sigs, 20) };
}

unsafe extern "win64" fn ddi_create_compute_shader(
    hdev: *mut c_void,
    p_code: *const u32,
    hshader: *mut c_void,
    _hrt: *mut c_void,
) {
    let _g = SudGuard::enter();
    unsafe { compile_ddi_shader(hdev, p_code, hshader, ptr::null(), 12) };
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
            dev.programs.retain(|&(v, p, _), prog| {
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

unsafe fn set_cb_ranges(
    ranges: &mut [(u32, u32)],
    start: u32,
    count: u32,
    first_const: *const u32,
    num_consts: *const u32,
) {
    let max_len = ranges.len();
    for i in 0..(count as usize) {
        let idx = start as usize + i;
        if idx >= max_len {
            break;
        }
        let first = if first_const.is_null() {
            0
        } else {
            unsafe { *first_const.add(i) }
        };
        let num = if num_consts.is_null() {
            0
        } else {
            unsafe { *num_consts.add(i) }
        };
        ranges[idx] = (first, num);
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
            unsafe {
                set_handle_slots(&mut dev.vs_cbs, start, count, handles);
                set_cb_ranges(
                    &mut dev.vs_cb_ranges,
                    start,
                    count,
                    ptr::null(),
                    ptr::null(),
                );
            }
        }
    });
}

unsafe extern "win64" fn ddi_vs_set_cbs_11_1(
    hdev: *mut c_void,
    start: u32,
    count: u32,
    handles: *const *const c_void,
    first_const: *const u32,
    num_consts: *const u32,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            unsafe {
                set_handle_slots(&mut dev.vs_cbs, start, count, handles);
                set_cb_ranges(&mut dev.vs_cb_ranges, start, count, first_const, num_consts);
            }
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
            unsafe {
                set_handle_slots(&mut dev.ps_cbs, start, count, handles);
                set_cb_ranges(
                    &mut dev.ps_cb_ranges,
                    start,
                    count,
                    ptr::null(),
                    ptr::null(),
                );
            }
        }
    });
}

unsafe extern "win64" fn ddi_ps_set_cbs_11_1(
    hdev: *mut c_void,
    start: u32,
    count: u32,
    handles: *const *const c_void,
    first_const: *const u32,
    num_consts: *const u32,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            unsafe {
                set_handle_slots(&mut dev.ps_cbs, start, count, handles);
                set_cb_ranges(&mut dev.ps_cb_ranges, start, count, first_const, num_consts);
            }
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
            unsafe {
                set_handle_slots(&mut dev.cs_cbs, start, count, handles);
                set_cb_ranges(
                    &mut dev.cs_cb_ranges,
                    start,
                    count,
                    ptr::null(),
                    ptr::null(),
                );
            }
        }
    });
}

unsafe extern "win64" fn ddi_cs_set_cbs_11_1(
    hdev: *mut c_void,
    start: u32,
    count: u32,
    handles: *const *const c_void,
    first_const: *const u32,
    num_consts: *const u32,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            unsafe {
                set_handle_slots(&mut dev.cs_cbs, start, count, handles);
                set_cb_ranges(&mut dev.cs_cb_ranges, start, count, first_const, num_consts);
            }
        }
    });
}

unsafe extern "win64" fn ddi_ps_set_srvs(
    hdev: *mut c_void,
    start: u32,
    count: u32,
    handles: *const *const c_void,
) {
    let mut guard = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let shared_res_ids = with_umd11(|st| {
        let mut to_pull: Option<Vec<u64>> = None;
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            unsafe { set_handle_slots(&mut dev.ps_srvs, start, count, handles) };
            let end = (start as usize)
                .saturating_add(count as usize)
                .min(dev.ps_srvs.len());
            for slot in (start as usize)..end {
                let srv_id = dev.ps_srvs[slot];
                if srv_id != 0
                    && let Some(view) = dev.srvs.get(&srv_id)
                    && let Some(res) = dev.resources.get(&view.res_id)
                    && res.opened_shared
                    && !res.gpu_written
                    && res.subresources.first().is_some_and(|s| s.km_alloc != 0)
                {
                    let list = to_pull.get_or_insert_with(Vec::new);
                    if !list.contains(&view.res_id) {
                        list.push(view.res_id);
                    }
                }
            }
        }
        to_pull
    });
    if let Some(ids) = shared_res_ids {
        for res_id in ids {
            guard = pull_opened_shared_res(guard, dev_id, res_id);
        }
    }
    let _g = guard;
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
    stencil_ref: u32,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let id = unsafe { read_drv_id(hstate) };
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            dev.ds_id = id;
            dev.stencil_ref = stencil_ref;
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

unsafe extern "win64" fn ddi_set_render_targets_10(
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

#[allow(clippy::too_many_arguments)]
unsafe extern "win64" fn ddi_set_render_targets_11(
    hdev: *mut c_void,
    ph_rtvs: *const *const c_void,
    num_rtvs: u32,
    _clear_slots: u32,
    h_dsv: *mut c_void,
    ph_uavs: *const *const c_void,
    _p_uav_init_counts: *const u32,
    uav_index: u32,
    num_uavs: u32,
    _uav_first_to_set: u32,
    _uav_num_updated: u32,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let dsv_id = unsafe { read_drv_id(h_dsv) };
    let rtv0 = if num_rtvs > 0 && !ph_rtvs.is_null() {
        unsafe { read_drv_id(*ph_rtvs) }
    } else {
        0
    };
    static RT_LOG: AtomicU64 = AtomicU64::new(0);
    if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
        && RT_LOG.fetch_add(1, Ordering::Relaxed) < 40
    {
        eprintln!(
            "[glassbone-d3d11] ddi_set_render_targets_11(dev=0x{dev_id:x}, num_views={num_rtvs}, rtv0=0x{rtv0:x})"
        );
    }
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
            dev.ps_uavs = [0; 8];
            if num_uavs > 0 && num_uavs <= 8 && uav_index < 8 && !ph_uavs.is_null() {
                unsafe { set_handle_slots(&mut dev.ps_uavs, uav_index, num_uavs, ph_uavs) };
            }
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
                        *slot = (
                            *vp,
                            *vp.add(1),
                            *vp.add(2),
                            *vp.add(3),
                            *vp.add(4),
                            *vp.add(5),
                        );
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

unsafe fn clear_rtv_impl(
    hdev: *mut c_void,
    hrtv: *mut c_void,
    color_rgba: *const f32,
    rects: &[[i32; 4]],
) {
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
        if dev.predication_skip {
            return;
        }
        if let Some(view) = dev.rtvs.get(&rtv_id).copied()
            && let Some(res) = dev.resources.get_mut(&view.res_id)
        {
            dev.clear_calls += 1;
            sync_resource_to_gl(gl_ref, res);
            res.mark_all_gpu_written();
            let eff_fmt = if view.format != 0 {
                view.format
            } else {
                res.format
            };
            let fi = dxgi_format_to_gl(eff_fmt, res.bind_flags);
            let rgba = if eff_fmt == PixelOutputs::DXGI_FORMAT_A8_UNORM {
                [rgba[3]; 4]
            } else {
                rgba
            };
            let max_slices = if res.gl_target == GL_TEXTURE_3D {
                (res.depth >> view.mip_slice).max(1)
            } else {
                res.array_size.max(1)
            };
            let slice_start = view.first_slice.min(max_slices - 1);
            let slice_cnt = if view.num_slices == 0 || view.num_slices == u32::MAX {
                max_slices - slice_start
            } else {
                view.num_slices.min(max_slices - slice_start)
            }
            .max(1);
            let is_signed_int = matches!(
                fi.internal,
                GL_R8I
                    | GL_RG8I
                    | GL_RGBA8I
                    | GL_R16I
                    | GL_RG16I
                    | GL_RGBA16I
                    | GL_R32I
                    | GL_RG32I
                    | GL_RGB32I
                    | GL_RGBA32I
            );
            bind_side_fbo(gl_ref, GL_FRAMEBUFFER, false);
            unsafe {
                if fi.is_srgb {
                    (gl_ref.enable)(GL_FRAMEBUFFER_SRGB);
                } else {
                    (gl_ref.disable)(GL_FRAMEBUFFER_SRGB);
                }
                (gl_ref.color_mask)(1, 1, 1, 1);
                for s in slice_start..(slice_start + slice_cnt) {
                    attach_fbo_view_slice(
                        gl_ref,
                        GL_FRAMEBUFFER,
                        GL_COLOR_ATTACHMENT0,
                        res,
                        view.mip_slice,
                        s,
                    );
                    if rects.is_empty() {
                        (gl_ref.disable)(GL_SCISSOR_TEST);
                        if fi.is_integer {
                            if is_signed_int {
                                let iv = [
                                    rgba[0] as i32,
                                    rgba[1] as i32,
                                    rgba[2] as i32,
                                    rgba[3] as i32,
                                ];
                                (gl_ref.clear_buffer_iv)(GL_COLOR, 0, iv.as_ptr());
                            } else {
                                let uv = [
                                    rgba[0].max(0.0) as u32,
                                    rgba[1].max(0.0) as u32,
                                    rgba[2].max(0.0) as u32,
                                    rgba[3].max(0.0) as u32,
                                ];
                                (gl_ref.clear_buffer_uiv)(GL_COLOR, 0, uv.as_ptr());
                            }
                        } else {
                            (gl_ref.clear_buffer_fv)(GL_COLOR, 0, rgba.as_ptr());
                        }
                    } else {
                        (gl_ref.enable)(GL_SCISSOR_TEST);
                        for r in rects {
                            let w = r[2].saturating_sub(r[0]);
                            let h = r[3].saturating_sub(r[1]);
                            if w <= 0 || h <= 0 {
                                continue;
                            }
                            (gl_ref.scissor)(r[0], r[1], w, h);
                            if fi.is_integer {
                                if is_signed_int {
                                    let iv = [
                                        rgba[0] as i32,
                                        rgba[1] as i32,
                                        rgba[2] as i32,
                                        rgba[3] as i32,
                                    ];
                                    (gl_ref.clear_buffer_iv)(GL_COLOR, 0, iv.as_ptr());
                                } else {
                                    let uv = [
                                        rgba[0].max(0.0) as u32,
                                        rgba[1].max(0.0) as u32,
                                        rgba[2].max(0.0) as u32,
                                        rgba[3].max(0.0) as u32,
                                    ];
                                    (gl_ref.clear_buffer_uiv)(GL_COLOR, 0, uv.as_ptr());
                                }
                            } else {
                                (gl_ref.clear_buffer_fv)(GL_COLOR, 0, rgba.as_ptr());
                            }
                        }
                        (gl_ref.disable)(GL_SCISSOR_TEST);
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
    static CLR_LOG: AtomicU64 = AtomicU64::new(0);
    if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
        && CLR_LOG.fetch_add(1, Ordering::Relaxed) < 5
    {
        eprintln!("[glassbone-d3d11] ddi_clear_rtv");
    }
    unsafe { clear_rtv_impl(hdev, hrtv, color_rgba, &[]) };
}

unsafe extern "win64" fn ddi_clear_view(
    hdev: *mut c_void,
    view_type: u32,
    hview: *mut c_void,
    color_rgba: *const f32,
    p_rects: *const [i32; 4],
    num_rects: u32,
) {
    let _g = SudGuard::enter();
    static CV_LOG: AtomicU64 = AtomicU64::new(0);
    if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
        && CV_LOG.fetch_add(1, Ordering::Relaxed) < 40
    {
        let dev_id = unsafe { read_drv_id(hdev) };
        eprintln!(
            "[glassbone-d3d11] ddi_clear_view(dev=0x{dev_id:x}, view_type={view_type}, hview={hview:p}, num_rects={num_rects})"
        );
    }
    if color_rgba.is_null() {
        return;
    }
    let rects = if !p_rects.is_null() && num_rects > 0 {
        unsafe { core::slice::from_raw_parts(p_rects, (num_rects as usize).min(256)) }
    } else {
        &[]
    };
    match view_type {
        // D3D10DDI_HT_RENDERTARGETVIEW
        2 => unsafe { clear_rtv_impl(hdev, hview, color_rgba, rects) },
        // D3D10DDI_HT_DEPTHSTENCILVIEW
        3 => {
            let depth = unsafe { *color_rgba };
            unsafe { clear_dsv_impl(hdev, hview, 1, depth, 0, rects) };
        }
        // D3D11DDI_HT_UNORDEREDACCESSVIEW
        12 => {
            let rgba = unsafe {
                [
                    *color_rgba,
                    *color_rgba.add(1),
                    *color_rgba.add(2),
                    *color_rgba.add(3),
                ]
            };
            unsafe { clear_uav_float_impl(hdev, hview, rgba, rects) };
        }
        _ => {}
    }
}

unsafe extern "win64" fn ddi_check_direct_flip_support(
    hdev: *mut c_void,
    hres1: *mut c_void,
    hres2: *mut c_void,
    flags: u32,
    p_supported: *mut i32,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let res1 = unsafe { read_drv_id(hres1) };
    let res2 = unsafe { read_drv_id(hres2) };
    let supported = with_umd11(|st| {
        let Some(dev) = st.devices.get(&dev_id) else {
            return 0i32;
        };
        let (Some(r1), Some(r2)) = (dev.resources.get(&res1), dev.resources.get(&res2)) else {
            return 0i32;
        };
        let compatible = r1.dim == 3
            && r2.dim == 3
            && r1.sample_count == 1
            && r2.sample_count == 1
            && r1.mip_levels == 1
            && r2.mip_levels == 1
            && r1.array_size == 1
            && r2.array_size == 1
            && r1.width == r2.width
            && r1.height == r2.height
            && r1.format == r2.format;
        i32::from(compatible)
    });
    static DFLIP_LOG: AtomicU64 = AtomicU64::new(0);
    if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
        && DFLIP_LOG.fetch_add(1, Ordering::Relaxed) < 40
    {
        eprintln!(
            "[glassbone-d3d11] ddi_check_direct_flip_support(dev=0x{dev_id:x}, res1=0x{res1:x}, res2=0x{res2:x}, flags=0x{flags:x}) -> {supported}"
        );
    }
    if !p_supported.is_null() {
        unsafe { *p_supported = supported };
    }
}

unsafe fn clear_dsv_impl(
    hdev: *mut c_void,
    hdsv: *mut c_void,
    flags: u32,
    depth: f32,
    stencil: u8,
    rects: &[[i32; 4]],
) {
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
        if dev.predication_skip {
            return;
        }
        if let Some(view) = dev.dsvs.get(&dsv_id).copied()
            && let Some(res) = dev.resources.get_mut(&view.res_id)
        {
            sync_resource_to_gl(gl_ref, res);
            res.mark_all_gpu_written();
            let fi = dxgi_format_to_gl(
                if view.format != 0 {
                    view.format
                } else {
                    res.format
                },
                res.bind_flags | 0x40,
            );
            let att = if fi.has_stencil {
                GL_DEPTH_STENCIL_ATTACHMENT
            } else {
                GL_DEPTH_ATTACHMENT
            };
            let max_slices = res.array_size.max(1);
            let slice_start = view.first_slice.min(max_slices - 1);
            let slice_cnt = if view.num_slices == 0 || view.num_slices == u32::MAX {
                max_slices - slice_start
            } else {
                view.num_slices.min(max_slices - slice_start)
            }
            .max(1);
            bind_side_fbo(gl_ref, GL_FRAMEBUFFER, true);
            unsafe {
                (gl_ref.depth_mask)(1);
                (gl_ref.stencil_mask)(0xFF);
                for s in slice_start..(slice_start + slice_cnt) {
                    attach_fbo_view_slice(gl_ref, GL_FRAMEBUFFER, att, res, view.mip_slice, s);
                    if rects.is_empty() {
                        (gl_ref.disable)(GL_SCISSOR_TEST);
                        match flags & 3 {
                            3 if fi.has_stencil => {
                                (gl_ref.clear_buffer_fi)(GL_DEPTH_STENCIL, 0, depth, stencil as i32)
                            }
                            2 if fi.has_stencil => {
                                let st_val = stencil as i32;
                                (gl_ref.clear_buffer_iv)(GL_STENCIL, 0, &st_val);
                            }
                            1 => (gl_ref.clear_buffer_fv)(GL_DEPTH, 0, &depth),
                            _ => {}
                        }
                    } else {
                        (gl_ref.enable)(GL_SCISSOR_TEST);
                        for r in rects {
                            let w = r[2].saturating_sub(r[0]);
                            let h = r[3].saturating_sub(r[1]);
                            if w <= 0 || h <= 0 {
                                continue;
                            }
                            (gl_ref.scissor)(r[0], r[1], w, h);
                            match flags & 3 {
                                3 if fi.has_stencil => (gl_ref.clear_buffer_fi)(
                                    GL_DEPTH_STENCIL,
                                    0,
                                    depth,
                                    stencil as i32,
                                ),
                                2 if fi.has_stencil => {
                                    let st_val = stencil as i32;
                                    (gl_ref.clear_buffer_iv)(GL_STENCIL, 0, &st_val);
                                }
                                1 => (gl_ref.clear_buffer_fv)(GL_DEPTH, 0, &depth),
                                _ => {}
                            }
                        }
                        (gl_ref.disable)(GL_SCISSOR_TEST);
                    }
                }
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
    unsafe { clear_dsv_impl(hdev, hdsv, flags, depth, stencil, &[]) };
}

unsafe extern "win64" fn ddi_clear_uav_uint(
    hdev: *mut c_void,
    huav: *mut c_void,
    values: *const u32,
) {
    let _g = SudGuard::enter();
    if values.is_null() {
        return;
    }
    let dev_id = unsafe { read_drv_id(hdev) };
    let uav_id = unsafe { read_drv_id(huav) };
    let vals = unsafe { [*values, *values.add(1), *values.add(2), *values.add(3)] };
    with_umd11(|st| {
        let Some(gl) = ensure_gl(st) else {
            return;
        };
        let gl_ptr = gl as *const Gl11Backend;
        let gl_ref = unsafe { &*gl_ptr };
        let Some(dev) = st.devices.get_mut(&dev_id) else {
            return;
        };
        if let Some(view) = dev.uavs.get(&uav_id).copied()
            && let Some(res) = dev.resources.get_mut(&view.res_id)
        {
            if res.is_buffer() {
                if let Some(sr) = res.subresources.first_mut() {
                    let pattern = vals[0].to_le_bytes();
                    for chunk in sr.data.as_chunks_mut::<4>().0 {
                        chunk.copy_from_slice(&pattern);
                    }
                    sr.dirty_cpu = true;
                }
                sync_resource_to_gl(gl_ref, res);
                res.gpu_written = true;
            } else {
                sync_resource_to_gl(gl_ref, res);
                res.gpu_written = true;
                bind_side_fbo(gl_ref, GL_FRAMEBUFFER, false);
                attach_fbo_view(gl_ref, GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, res, view);
                unsafe {
                    (gl_ref.disable)(GL_SCISSOR_TEST);
                    (gl_ref.color_mask)(1, 1, 1, 1);
                    (gl_ref.clear_buffer_uiv)(GL_COLOR, 0, vals.as_ptr());
                }
            }
        }
    });
}

unsafe fn clear_uav_float_impl(
    hdev: *mut c_void,
    huav: *mut c_void,
    vals: [f32; 4],
    rects: &[[i32; 4]],
) {
    let dev_id = unsafe { read_drv_id(hdev) };
    let uav_id = unsafe { read_drv_id(huav) };
    with_umd11(|st| {
        let Some(gl) = ensure_gl(st) else {
            return;
        };
        let gl_ptr = gl as *const Gl11Backend;
        let gl_ref = unsafe { &*gl_ptr };
        let Some(dev) = st.devices.get_mut(&dev_id) else {
            return;
        };
        if let Some(view) = dev.uavs.get(&uav_id).copied()
            && let Some(res) = dev.resources.get_mut(&view.res_id)
        {
            if res.is_buffer() {
                if let Some(sr) = res.subresources.first_mut() {
                    let pattern = vals[0].to_bits().to_le_bytes();
                    for chunk in sr.data.as_chunks_mut::<4>().0 {
                        chunk.copy_from_slice(&pattern);
                    }
                    sr.dirty_cpu = true;
                }
                sync_resource_to_gl(gl_ref, res);
                res.gpu_written = true;
            } else {
                sync_resource_to_gl(gl_ref, res);
                res.gpu_written = true;
                bind_side_fbo(gl_ref, GL_FRAMEBUFFER, false);
                attach_fbo_view(gl_ref, GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, res, view);
                unsafe {
                    (gl_ref.color_mask)(1, 1, 1, 1);
                    if rects.is_empty() {
                        (gl_ref.disable)(GL_SCISSOR_TEST);
                        (gl_ref.clear_buffer_fv)(GL_COLOR, 0, vals.as_ptr());
                    } else {
                        (gl_ref.enable)(GL_SCISSOR_TEST);
                        for r in rects {
                            let w = r[2].saturating_sub(r[0]);
                            let h = r[3].saturating_sub(r[1]);
                            if w <= 0 || h <= 0 {
                                continue;
                            }
                            (gl_ref.scissor)(r[0], r[1], w, h);
                            (gl_ref.clear_buffer_fv)(GL_COLOR, 0, vals.as_ptr());
                        }
                        (gl_ref.disable)(GL_SCISSOR_TEST);
                    }
                }
            }
        }
    });
}

unsafe extern "win64" fn ddi_clear_uav_float(
    hdev: *mut c_void,
    huav: *mut c_void,
    values: *const f32,
) {
    let _g = SudGuard::enter();
    if values.is_null() {
        return;
    }
    let vals = unsafe { [*values, *values.add(1), *values.add(2), *values.add(3)] };
    unsafe { clear_uav_float_impl(hdev, huav, vals, &[]) };
}

/* ---------------- Queries & Predication ---------------- */

unsafe extern "win64" fn ddi_create_query(
    hdev: *mut c_void,
    p_create: *const u32,
    hquery: *mut c_void,
    _hrt_query: *mut c_void,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let id = alloc_id();
    unsafe { write_drv_id(hquery, id) };
    let query_type = if !p_create.is_null() {
        unsafe { *p_create }
    } else {
        0
    };
    with_umd11(|st| {
        let mut gl_query = 0u32;
        if matches!(query_type, 1 | 2 | 5)
            && let Some(gl) = ensure_gl(st)
        {
            unsafe { (gl.gen_queries)(1, &mut gl_query) };
        }
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            dev.queries.insert(
                id,
                D3d11Query {
                    query_type,
                    gl_query,
                    active: false,
                    ended: false,
                    cached_u64: 0,
                    end_timestamp_ns: 0,
                },
            );
        }
    });
}

unsafe extern "win64" fn ddi_destroy_query(hdev: *mut c_void, hquery: *mut c_void) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let qid = unsafe { read_drv_id(hquery) };
    with_umd11(|st| {
        let removed = st.devices.get_mut(&dev_id).and_then(|d| {
            if d.active_occlusion_query == qid {
                d.active_occlusion_query = 0;
            }
            d.queries.remove(&qid)
        });
        if let Some(q) = removed
            && q.gl_query != 0
            && let Some(gl) = ensure_gl(st)
        {
            unsafe { (gl.delete_queries)(1, &q.gl_query) };
        }
    });
}

unsafe extern "win64" fn ddi_query_begin(hdev: *mut c_void, hquery: *mut c_void) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let qid = unsafe { read_drv_id(hquery) };
    with_umd11(|st| {
        let Some(gl) = ensure_gl(st) else {
            return;
        };
        let gl_ptr = gl as *const Gl11Backend;
        let gl_ref = unsafe { &*gl_ptr };
        let Some(dev) = st.devices.get_mut(&dev_id) else {
            return;
        };
        if let Some(q) = dev.queries.get_mut(&qid) {
            q.ended = false;
            if matches!(q.query_type, 1 | 5) && q.gl_query != 0 && dev.active_occlusion_query == 0 {
                unsafe { (gl_ref.begin_query)(GL_SAMPLES_PASSED, q.gl_query) };
                q.active = true;
                dev.active_occlusion_query = qid;
            }
        }
    });
}

unsafe extern "win64" fn ddi_query_end(hdev: *mut c_void, hquery: *mut c_void) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let qid = unsafe { read_drv_id(hquery) };
    with_umd11(|st| {
        let Some(gl) = ensure_gl(st) else {
            return;
        };
        let gl_ptr = gl as *const Gl11Backend;
        let gl_ref = unsafe { &*gl_ptr };
        let Some(dev) = st.devices.get_mut(&dev_id) else {
            return;
        };
        let now_ns = dev.start_time.elapsed().as_nanos() as u64;
        if let Some(q) = dev.queries.get_mut(&qid) {
            if q.active && matches!(q.query_type, 1 | 5) {
                unsafe { (gl_ref.end_query)(GL_SAMPLES_PASSED) };
                q.active = false;
                if dev.active_occlusion_query == qid {
                    dev.active_occlusion_query = 0;
                }
            }
            if q.query_type == 0 {
                unsafe { (gl_ref.flush)() };
            } else if q.query_type == 2
                && q.gl_query != 0
                && let Some(qc) = gl_ref.query_counter
            {
                unsafe { qc(q.gl_query, GL_TIMESTAMP) };
            }
            q.end_timestamp_ns = now_ns;
            q.ended = true;
        }
    });
}

unsafe extern "win64" fn ddi_query_get_data(
    hdev: *mut c_void,
    hquery: *mut c_void,
    p_data: *mut u8,
    data_size: u32,
    _flags: u32,
) {
    let _g = SudGuard::enter();
    if p_data.is_null() || data_size == 0 {
        return;
    }
    let dev_id = unsafe { read_drv_id(hdev) };
    let qid = unsafe { read_drv_id(hquery) };
    let sz = data_size as usize;
    unsafe { ptr::write_bytes(p_data, 0, sz) };
    with_umd11(|st| {
        let Some(gl) = ensure_gl(st) else {
            return;
        };
        let gl_ptr = gl as *const Gl11Backend;
        let gl_ref = unsafe { &*gl_ptr };
        let Some(dev) = st.devices.get_mut(&dev_id) else {
            return;
        };
        let now_ns = dev.start_time.elapsed().as_nanos() as u64;
        let Some(q) = dev.queries.get_mut(&qid) else {
            if sz >= 4 {
                unsafe { *(p_data as *mut u32) = 1 };
            }
            return;
        };
        match q.query_type {
            // D3D10DDI_QUERY_EVENT (0): BOOL (4 bytes)
            // Flush rather than glFinish() to avoid a full synchronous virgl GPU stall on every poll.
            0 => {
                unsafe { (gl_ref.flush)() };
                if sz >= 4 {
                    unsafe { *(p_data as *mut u32) = 1 };
                }
            }
            // D3D10DDI_QUERY_OCCLUSION (1): UINT64 (8 bytes)
            1 => {
                let mut samples = q.cached_u64;
                if q.gl_query != 0 && q.ended {
                    unsafe {
                        (gl_ref.get_query_obj_ui64v)(q.gl_query, GL_QUERY_RESULT, &mut samples)
                    };
                    q.cached_u64 = samples;
                }
                if sz >= 8 {
                    unsafe { *(p_data as *mut u64) = samples };
                }
            }
            // D3D10DDI_QUERY_TIMESTAMP (2): UINT64 (8 bytes)
            2 => {
                let mut ts = if q.end_timestamp_ns != 0 {
                    q.end_timestamp_ns
                } else {
                    now_ns
                };
                if q.gl_query != 0 && q.ended && gl_ref.query_counter.is_some() {
                    let mut gpu_ns = 0u64;
                    unsafe {
                        (gl_ref.get_query_obj_ui64v)(q.gl_query, GL_QUERY_RESULT, &mut gpu_ns);
                    }
                    if gpu_ns != 0 {
                        ts = gpu_ns;
                    }
                }
                if sz >= 8 {
                    unsafe { *(p_data as *mut u64) = ts };
                }
            }
            // D3D10DDI_QUERY_TIMESTAMPDISJOINT (3): { UINT64 Frequency; BOOL Disjoint; }
            3 => {
                if sz >= 8 {
                    unsafe { *(p_data as *mut u64) = 1_000_000_000 }; // 1 GHz
                }
                if sz >= 12 {
                    unsafe { *(p_data.add(8) as *mut u32) = 0 }; // Disjoint = FALSE
                }
            }
            // D3D10DDI_QUERY_OCCLUSIONPREDICATE (5): BOOL (4 bytes)
            5 => {
                let mut samples = q.cached_u64;
                if q.gl_query != 0 && q.ended {
                    unsafe {
                        (gl_ref.get_query_obj_ui64v)(q.gl_query, GL_QUERY_RESULT, &mut samples)
                    };
                    q.cached_u64 = samples;
                }
                if sz >= 4 {
                    unsafe { *(p_data as *mut u32) = u32::from(samples > 0) };
                }
            }
            // PIPELINESTATS (4) / STREAMOUTPUTSTATS (6) / STREAMOVERFLOWPREDICATE (7): zeroed OK
            _ => {}
        }
    });
}

unsafe extern "win64" fn ddi_set_predication(
    hdev: *mut c_void,
    hquery: *mut c_void,
    predicate_value: i32,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let qid = unsafe { read_drv_id(hquery) };
    with_umd11(|st| {
        let gl_ptr = if qid != 0 {
            ensure_gl(st).map(|g| g as *const Gl11Backend)
        } else {
            None
        };
        let Some(dev) = st.devices.get_mut(&dev_id) else {
            return;
        };
        if qid == 0 {
            dev.predication_skip = false;
            return;
        }
        if let Some(q) = dev.queries.get_mut(&qid) {
            let mut samples = q.cached_u64;
            if let Some(gp) = gl_ptr
                && q.gl_query != 0
                && q.ended
            {
                unsafe {
                    ((*gp).get_query_obj_ui64v)(q.gl_query, GL_QUERY_RESULT, &mut samples);
                }
                q.cached_u64 = samples;
            }
            // If predicate_value == 0: skip when samples == 0; else skip when samples != 0
            dev.predication_skip = if predicate_value == 0 {
                samples == 0
            } else {
                samples != 0
            };
        } else {
            dev.predication_skip = false;
        }
    });
}

unsafe extern "win64" fn ddi_draw(hdev: *mut c_void, vertex_count: u32, start_vertex: u32) {
    let _g = SudGuard::enter();
    static DRAW_LOG: AtomicU64 = AtomicU64::new(0);
    if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
        && DRAW_LOG.fetch_add(1, Ordering::Relaxed) < 5
    {
        eprintln!("[glassbone-d3d11] ddi_draw(v={vertex_count})");
    }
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
    start_instance: u32,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    static DI_LOG: AtomicU64 = AtomicU64::new(0);
    if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
        && DI_LOG.fetch_add(1, Ordering::Relaxed) < 20
    {
        eprintln!(
            "[glassbone-d3d11] ddi_draw_instanced(dev=0x{dev_id:x}, v={vertex_count}, inst={instance_count})"
        );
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
        if prepare_draw_pipeline(gl_ref, dev).is_some() {
            let mode = d3d11_topology_to_gl(dev.ia_topology);
            unsafe {
                if let Some(f) = gl_ref.draw_arrays_inst_base {
                    f(
                        mode,
                        start_vertex as i32,
                        vertex_count as i32,
                        instance_count as i32,
                        start_instance,
                    );
                } else {
                    (gl_ref.draw_arrays_inst)(
                        mode,
                        start_vertex as i32,
                        vertex_count as i32,
                        instance_count as i32,
                    );
                }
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
    static DX_LOG: AtomicU64 = AtomicU64::new(0);
    if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
        && DX_LOG.fetch_add(1, Ordering::Relaxed) < 20
    {
        eprintln!("[glassbone-d3d11] ddi_draw_indexed(dev=0x{dev_id:x}, idx={index_count})");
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
        if prepare_draw_pipeline(gl_ref, dev).is_some() {
            let (ib_id, fmt, ib_off) = dev.ia_ib;
            let ib_gl_buf = dev.resources.get_mut(&ib_id).map(|res| {
                sync_resource_to_gl(gl_ref, res);
                res.gl_buf
            });
            if let Some(gl_buf) = ib_gl_buf {
                let (idx_ty, idx_sz) = if fmt == 42 {
                    (GL_UNSIGNED_INT, 4usize)
                } else {
                    (GL_UNSIGNED_SHORT, 2usize)
                };
                let byte_off = (ib_off as usize) + (start_index as usize) * idx_sz;
                let mode = d3d11_topology_to_gl(dev.ia_topology);
                unsafe {
                    (gl_ref.bind_buffer)(GL_ELEMENT_ARRAY_BUFFER, gl_buf);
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
    start_instance: u32,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    static DXI_LOG: AtomicU64 = AtomicU64::new(0);
    if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
        && DXI_LOG.fetch_add(1, Ordering::Relaxed) < 20
    {
        eprintln!(
            "[glassbone-d3d11] ddi_draw_indexed_instanced(dev=0x{dev_id:x}, idx={index_count}, inst={instance_count})"
        );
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
        if prepare_draw_pipeline(gl_ref, dev).is_some() {
            let (ib_id, fmt, ib_off) = dev.ia_ib;
            let ib_gl_buf = dev.resources.get_mut(&ib_id).map(|res| {
                sync_resource_to_gl(gl_ref, res);
                res.gl_buf
            });
            if let Some(gl_buf) = ib_gl_buf {
                let (idx_ty, idx_sz) = if fmt == 42 {
                    (GL_UNSIGNED_INT, 4usize)
                } else {
                    (GL_UNSIGNED_SHORT, 2usize)
                };
                let byte_off = (ib_off as usize) + (start_index as usize) * idx_sz;
                let mode = d3d11_topology_to_gl(dev.ia_topology);
                unsafe {
                    (gl_ref.bind_buffer)(GL_ELEMENT_ARRAY_BUFFER, gl_buf);
                    if let Some(f) = gl_ref.draw_elems_inst_base_inst {
                        f(
                            mode,
                            index_count as i32,
                            idx_ty,
                            byte_off as *const c_void,
                            instance_count as i32,
                            base_vertex,
                            start_instance,
                        );
                    } else {
                        (gl_ref.draw_elems_inst_base)(
                            mode,
                            index_count as i32,
                            idx_ty,
                            byte_off as *const c_void,
                            instance_count as i32,
                            base_vertex,
                        );
                    }
                }
                dev.draw_calls += 1;
            }
        }
    });
}

unsafe extern "win64" fn ddi_draw_indexed_instanced_indirect(
    hdev: *mut c_void,
    hbuf_args: *mut c_void,
    aligned_byte_offset: u32,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let args_id = unsafe { read_drv_id(hbuf_args) };
    with_umd11(|st| {
        let Some(gl) = ensure_gl(st) else {
            return;
        };
        let gl_ptr = gl as *const Gl11Backend;
        let gl_ref = unsafe { &*gl_ptr };
        let Some(draw_indirect) = gl_ref.draw_elems_indirect else {
            return;
        };
        let Some(dev) = st.devices.get_mut(&dev_id) else {
            return;
        };
        if prepare_draw_pipeline(gl_ref, dev).is_some() {
            let args_gl_buf = dev.resources.get_mut(&args_id).map(|res| {
                sync_resource_to_gl(gl_ref, res);
                res.gl_buf
            });
            let (ib_id, fmt, _) = dev.ia_ib;
            let ib_gl_buf = dev.resources.get_mut(&ib_id).map(|res| {
                sync_resource_to_gl(gl_ref, res);
                res.gl_buf
            });
            if let (Some(abuf), Some(ibuf)) = (args_gl_buf, ib_gl_buf)
                && abuf != 0
                && ibuf != 0
            {
                let idx_ty = if fmt == 42 {
                    GL_UNSIGNED_INT
                } else {
                    GL_UNSIGNED_SHORT
                };
                let mode = d3d11_topology_to_gl(dev.ia_topology);
                unsafe {
                    (gl_ref.bind_buffer)(GL_ELEMENT_ARRAY_BUFFER, ibuf);
                    (gl_ref.bind_buffer)(GL_DRAW_INDIRECT_BUFFER, abuf);
                    draw_indirect(mode, idx_ty, aligned_byte_offset as usize as *const c_void);
                    (gl_ref.bind_buffer)(GL_DRAW_INDIRECT_BUFFER, 0);
                }
                dev.draw_calls += 1;
            }
        }
    });
}

unsafe extern "win64" fn ddi_draw_instanced_indirect(
    hdev: *mut c_void,
    hbuf_args: *mut c_void,
    aligned_byte_offset: u32,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let args_id = unsafe { read_drv_id(hbuf_args) };
    with_umd11(|st| {
        let Some(gl) = ensure_gl(st) else {
            return;
        };
        let gl_ptr = gl as *const Gl11Backend;
        let gl_ref = unsafe { &*gl_ptr };
        let Some(draw_indirect) = gl_ref.draw_arrays_indirect else {
            return;
        };
        let Some(dev) = st.devices.get_mut(&dev_id) else {
            return;
        };
        if prepare_draw_pipeline(gl_ref, dev).is_some() {
            let args_gl_buf = dev.resources.get_mut(&args_id).map(|res| {
                sync_resource_to_gl(gl_ref, res);
                res.gl_buf
            });
            if let Some(abuf) = args_gl_buf
                && abuf != 0
            {
                let mode = d3d11_topology_to_gl(dev.ia_topology);
                unsafe {
                    (gl_ref.bind_buffer)(GL_DRAW_INDIRECT_BUFFER, abuf);
                    draw_indirect(mode, aligned_byte_offset as usize as *const c_void);
                    (gl_ref.bind_buffer)(GL_DRAW_INDIRECT_BUFFER, 0);
                }
                dev.draw_calls += 1;
            }
        }
    });
}

fn prepare_compute_dispatch(gl_ref: &Gl11Backend, dev: &mut D3d11Device) -> bool {
    if dev.predication_skip {
        return false;
    }
    let prog = dev
        .shaders
        .get(&dev.cs_id)
        .map(|s| s.compute_prog)
        .unwrap_or(0);
    if prog == 0 {
        return false;
    }
    unsafe { (gl_ref.use_program)(prog) };
    for slot in 0..14usize {
        if dev.cs_cbs[slot] != 0
            && let Some(res) = dev.resources.get_mut(&dev.cs_cbs[slot])
        {
            sync_resource_to_gl(gl_ref, res);
            bind_constant_buffer(
                gl_ref,
                CS_CB_BINDING_BASE + slot as u32,
                res,
                dev.cs_cb_ranges[slot],
            );
        }
    }
    for slot in 0..16usize {
        bind_srv_slot(
            gl_ref,
            dev,
            dev.cs_srvs[slot],
            dev.cs_id,
            dev.cs_samplers,
            slot,
            CS_TEX_UNIT_BASE + slot as u32,
            CS_SRV_BUF_BINDING_BASE + slot as u32,
        );
    }
    for slot in 0..8usize {
        if dev.cs_uavs[slot] != 0 {
            bind_uav_slot(gl_ref, dev, dev.cs_uavs[slot], slot as u32);
        }
    }
    true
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
        if prepare_compute_dispatch(gl_ref, dev) {
            let trace_frame = trace_d3d11_frame_target();
            if trace_frame != 0 && dev.present_frames == trace_frame {
                eprintln!(
                    "[glassbone-d3d11-f{}] DISPATCH cs=0x{:x} ({},{},{})",
                    trace_frame, dev.cs_id, x, y, z
                );
            }
            unsafe {
                (gl_ref.dispatch_compute)(x.max(1), y.max(1), z.max(1));
                (gl_ref.memory_barrier)(GL_ALL_BARRIER_BITS);
            }
        }
    });
}

unsafe extern "win64" fn ddi_dispatch_indirect(
    hdev: *mut c_void,
    hbuf_args: *mut c_void,
    aligned_byte_offset: u32,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let args_id = unsafe { read_drv_id(hbuf_args) };
    with_umd11(|st| {
        let Some(gl) = ensure_gl(st) else {
            return;
        };
        let gl_ptr = gl as *const Gl11Backend;
        let gl_ref = unsafe { &*gl_ptr };
        let Some(dispatch_ind) = gl_ref.dispatch_compute_indirect else {
            return;
        };
        let Some(dev) = st.devices.get_mut(&dev_id) else {
            return;
        };
        if prepare_compute_dispatch(gl_ref, dev) {
            let args_gl_buf = dev.resources.get_mut(&args_id).map(|res| {
                sync_resource_to_gl(gl_ref, res);
                res.gl_buf
            });
            if let Some(abuf) = args_gl_buf
                && abuf != 0
            {
                unsafe {
                    (gl_ref.bind_buffer)(GL_DISPATCH_INDIRECT_BUFFER, abuf);
                    dispatch_ind(aligned_byte_offset as isize);
                    (gl_ref.bind_buffer)(GL_DISPATCH_INDIRECT_BUFFER, 0);
                    (gl_ref.memory_barrier)(GL_ALL_BARRIER_BITS);
                }
            }
        }
    });
}

unsafe extern "win64" fn ddi_set_resource_min_lod(
    hdev: *mut c_void,
    hres: *mut c_void,
    min_lod: f32,
) {
    let _g = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let res_id = unsafe { read_drv_id(hres) };
    with_umd11(|st| {
        let Some(gl) = ensure_gl(st) else {
            return;
        };
        let gl_ptr = gl as *const Gl11Backend;
        let gl_ref = unsafe { &*gl_ptr };
        if let Some(dev) = st.devices.get_mut(&dev_id)
            && let Some(res) = dev.resources.get_mut(&res_id)
            && !res.is_buffer()
        {
            sync_resource_to_gl(gl_ref, res);
            if res.gl_tex != 0
                && !matches!(
                    res.gl_target,
                    GL_TEXTURE_2D_MULTISAMPLE | GL_TEXTURE_2D_MULTISAMPLE_ARRAY
                )
            {
                unsafe {
                    (gl_ref.bind_texture)(res.gl_target, res.gl_tex);
                    (gl_ref.tex_param_f)(
                        res.gl_target,
                        GL_TEXTURE_MIN_LOD,
                        min_lod.clamp(0.0, 16.0),
                    );
                }
            }
        }
    });
}

unsafe fn ddi_flush_impl(guard: SudGuard, hdev: *mut c_void) {
    static FLUSH_LOG: AtomicU64 = AtomicU64::new(0);
    if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
        && FLUSH_LOG.fetch_add(1, Ordering::Relaxed) < 40
    {
        let dev_id = unsafe { read_drv_id(hdev) };
        with_umd11(|st| {
            if let Some(d) = st.devices.get(&dev_id) {
                eprintln!(
                    "[glassbone-d3d11] ddi_flush(dev=0x{dev_id:x}, res={}, rtv={}, srv={}, sh={}, draws={}, clears={}, pres={})",
                    d.resources.len(),
                    d.rtvs.len(),
                    d.srvs.len(),
                    d.shaders.len(),
                    d.draw_calls,
                    d.clear_calls,
                    d.present_frames
                );
            }
        });
    }
    drop(unsafe { hand_over_shared(guard, hdev, None) });
}

/// Writes what this device has drawn or copied into shared resources to their allocations, where other
/// programs read it: all of them, or only some. Returns with a new guard, as this calls the runtime.
unsafe fn hand_over_shared(guard: SudGuard, hdev: *const c_void, only: Option<&[u64]>) -> SudGuard {
    let dev_id = unsafe { read_drv_id(hdev) };
    let push_jobs = with_umd11(|st| {
        if let Some(gl) = ensure_gl(st) {
            unsafe { (gl.flush)() };
        }
        let gl_ptr = st.gl.as_ref().map(|g| g as *const Gl11Backend);
        let dev = st.devices.get_mut(&dev_id)?;
        if dev.callbacks.rt == 0
            || dev.callbacks.kmt.lock.is_none()
            || dev.callbacks.kmt.unlock.is_none()
        {
            return None;
        }
        let cb = dev.callbacks;
        let mut jobs: Vec<(u64, u32, u32, u32, u32, Vec<u8>)> = Vec::new();
        for (&res_id, res) in &mut dev.resources {
            if !res.is_shared || only.is_some_and(|ids| !ids.contains(&res_id)) {
                continue;
            }
            let dirty_gpu =
                res.gpu_written || res.subresources.first().is_some_and(|s| s.gpu_written);
            let dirty_km = res.subresources.first().is_some_and(|s| s.dirty_km);
            if !dirty_gpu && !dirty_km {
                continue;
            }
            if dirty_gpu && let Some(gp) = gl_ptr {
                readback_resource_from_gl(unsafe { &*gp }, res, 0);
            }
            let fi = dxgi_format_to_gl(res.format, res.bind_flags);
            if let Some(sr) = res.subresources.first_mut()
                && sr.km_alloc != 0
                && !sr.data.is_empty()
            {
                let rows = if fi.is_compressed {
                    sr.height.div_ceil(4).max(1)
                } else {
                    sr.height.max(1)
                };
                sr.dirty_km = false;
                jobs.push((
                    res_id,
                    sr.km_alloc,
                    sr.row_pitch,
                    res.km_pitch,
                    rows,
                    sr.data.to_vec(),
                ));
            }
        }
        if jobs.is_empty() {
            None
        } else {
            Some((cb, jobs))
        }
    });
    let Some((cb, mut jobs)) = push_jobs else {
        return guard;
    };
    drop(guard);
    for job in &mut jobs {
        let _ = unsafe { km_lock_copy_out(cb, &mut job.1, &job.5, job.2, job.3, job.4) };
    }
    let guard = SudGuard::enter();
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            for &(res_id, h_alloc, ..) in &jobs {
                if let Some(res) = dev.resources.get_mut(&res_id)
                    && let Some(sr) = res.subresources.first_mut()
                {
                    sr.km_alloc = h_alloc;
                }
            }
        }
    });
    drop(jobs);
    guard
}

unsafe extern "win64" fn ddi_flush(hdev: *mut c_void) {
    let guard = SudGuard::enter();
    unsafe { ddi_flush_impl(guard, hdev) };
}

unsafe extern "win64" fn ddi_flush_11_1(hdev: *mut c_void, _flags: u32) -> i32 {
    let guard = SudGuard::enter();
    unsafe { ddi_flush_impl(guard, hdev) };
    1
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
                    (gl_ref.bind_texture)(res.gl_target, res.gl_tex);
                    (gl_ref.tex_param_i)(
                        res.gl_target,
                        GL_TEXTURE_MIN_FILTER,
                        GL_LINEAR_MIPMAP_LINEAR,
                    );
                    (gl_ref.gen_mipmap)(res.gl_target);
                }
            }
        }
    });
}

fn d3d11_format_ddi_caps(format: u32) -> u32 {
    // D3D10_DDI_FORMAT_SUPPORT_* bitmask:
    // SHADER_SAMPLE(0x01) | RENDERTARGET(0x02) | BLENDABLE(0x04) | MULTISAMPLE_RENDERTARGET(0x08) |
    // MULTISAMPLE_LOAD(0x10) | NOT_SUPPORTED(0x80000000)
    const ALL_COLOR: u32 = 0x0000_001F;
    const COLOR_NO_MSAA: u32 = 0x0000_0007;
    const INT_RT: u32 = 0x0000_001A;
    const DEPTH_ONLY: u32 = 0x0000_0008;
    const DEPTH_SRV: u32 = 0x0000_0011;
    const STENCIL_SRV: u32 = 0x0000_0010;
    const SAMPLE_ONLY: u32 = 0x0000_0001;
    match format {
        // Float / UNORM / SNORM / SRGB renderable, blendable & MSAA-capable color formats
        1
        | 2
        | 9..=11
        | 13
        | 15
        | 16
        | 23
        | 24
        | 26..=29
        | 31
        | 33..=35
        | 37
        | 39
        | 41
        | 48
        | 49
        | 51
        | 53
        | 54
        | 56
        | 58
        | 60
        | 61
        | 63
        | 87
        | 88
        | 90..=93 => ALL_COLOR,
        // A8_UNORM (65), B5G6R5_UNORM (85), B5G5R5A1_UNORM (86), B4G4R4A4_UNORM (115):
        // renderable + blendable + sampleable (no MSAA)
        65 | 85 | 86 | 115 => COLOR_NO_MSAA,
        // 96-bit RGB32 formats (5..=8): buffer/texture only, not MSAA RT
        5 | 6 => SAMPLE_ONLY,
        7 | 8 => 0,
        // DXGI_FORMAT_R10G10B10_XR_BIAS_A2_UNORM (89): FL 11_0+ display/cast-only (no sample/RT/blend/MSAA DDI bits)
        89 => 0,
        // Integer color formats (RT + MSAA, not blendable / filter-sampleable)
        3 | 4 | 12 | 14 | 17 | 18 | 25 | 30 | 32 | 36 | 38 | 42 | 43 | 50 | 52 | 57 | 59 | 62
        | 64 => INT_RT,
        // Depth / Stencil formats (DSV + MSAA; not directly SHADER_SAMPLE)
        19 | 20 | 40 | 44 | 45 | 55 => DEPTH_ONLY,
        // Depth SRV alias formats (R32_FLOAT_X8X24_TYPELESS, R24_UNORM_X8_TYPELESS)
        21 | 46 => DEPTH_SRV,
        // Stencil SRV alias formats (X32_TYPELESS_G8X24_UINT, X24_TYPELESS_G8_UINT)
        22 | 47 => STENCIL_SRV,
        // Block-compressed formats BC1..BC7 (shader sampleable)
        70..=84 | 94..=99 => SAMPLE_ONLY,
        _ => 0x8000_0000, // D3D10_DDI_FORMAT_SUPPORT_NOT_SUPPORTED
    }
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
    unsafe { *p_caps = d3d11_format_ddi_caps(format) };
}

unsafe extern "win64" fn ddi_check_msaa_quality(
    _hdev: *mut c_void,
    format: u32,
    sample_count: u32,
    p_levels: *mut u32,
) {
    let _g = SudGuard::enter();
    if !p_levels.is_null() {
        let caps = d3d11_format_ddi_caps(format);
        let msaa_ok = (caps & 0x08) != 0;
        let is_compressed = matches!(format, 70..=84 | 94..=99);
        let levels = match sample_count {
            1 if !is_compressed => 1,
            2 | 4 | 8 if msaa_ok => 1,
            _ => 0,
        };
        unsafe { *p_levels = levels };
    }
}

unsafe extern "win64" fn ddi_check_msaa_quality_1_3(
    hdev: *mut c_void,
    format: u32,
    sample_count: u32,
    flags: u32,
    p_levels: *mut u32,
) {
    if flags != 0 {
        let _g = SudGuard::enter();
        if !p_levels.is_null() {
            unsafe { *p_levels = 0 };
        }
        return;
    }
    unsafe { ddi_check_msaa_quality(hdev, format, sample_count, p_levels) };
}

unsafe extern "win64" fn ddi_check_counter_info(_hdev: *mut c_void, p_info: *mut u8) {
    let _g = SudGuard::enter();
    if !p_info.is_null() {
        unsafe { ptr::write_bytes(p_info, 0, 12) };
    }
}

unsafe extern "win64" fn ddi_destroy_device(hdev: *mut c_void) {
    let guard = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(hdev) };
    let Some(dev) = with_umd11(|st| {
        let dev = st.devices.remove(&dev_id)?;
        if st.gl.is_some()
            && let Some(gl) = ensure_gl(st)
        {
            for res in dev.resources.values() {
                res.delete_gl(gl);
            }
        }
        Some(dev)
    }) else {
        return;
    };
    drop(guard);
    // Runtime callbacks can reenter the driver. Any in-flight Present owns
    // its detached handles and will release them on return.
    unsafe {
        for res in dev.resources.values() {
            res.release_allocations(dev.callbacks);
        }
        dev.callbacks.destroy(dev.km_ctx);
    }
    let _guard = SudGuard::enter();
    drop(dev);
}

/* ---------------- DXGI DDI Base Functions ---------------- */

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct D3dddiAllocationList {
    h_allocation: u32,
    flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct D3dddiPatchLocationList {
    allocation_index: u32,
    slot_id: u32,
    driver_id: u32,
    allocation_offset: u32,
    patch_offset: u32,
    split_offset: u32,
}

#[repr(C)]
struct D3dddiCbRender {
    command_length: u32,
    command_offset: u32,
    num_allocations: u32,
    num_patch_locations: u32,
    p_new_command_buffer: *mut c_void,
    new_command_buffer_size: u32,
    _pad0: u32,
    p_new_allocation_list: *mut D3dddiAllocationList,
    new_allocation_list_size: u32,
    _pad1: u32,
    p_new_patch_location_list: *mut D3dddiPatchLocationList,
    new_patch_location_list_size: u32,
    flags: u32,
    h_context: usize,
    broadcast_context_count: u32,
    _pad2: u32,
    broadcast_context: [usize; 64],
    queued_buffer_count: u32,
    _pad3: u32,
    new_command_buffer_va: u64,
    p_private_driver_data: *mut c_void,
    private_driver_data_size: u32,
    marker_log_type: u32,
    _reserved_tail: [u64; 8],
}

#[derive(Clone, Copy, Default)]
struct KmRenderBuffers {
    cmd_buf: usize,
    cmd_sz: u32,
    alloc_list: usize,
    alloc_sz: u32,
    patch_list: usize,
    patch_sz: u32,
}

impl KmRenderBuffers {
    fn is_valid(self) -> bool {
        self.cmd_buf != 0
            && self.cmd_sz >= 4
            && self.alloc_list != 0
            && self.alloc_sz >= 2
            && self.patch_list != 0
            && self.patch_sz >= 1
    }
}

#[repr(C)]
struct D3dddiCbCreateContext {
    node_ordinal: u32,
    engine_affinity: u32,
    flags: u32,
    _pad0: u32,
    p_private_driver_data: *mut c_void,
    private_driver_data_size: u32,
    _pad1a: u32,
    h_context: usize,
    p_command_buffer: *mut c_void,
    command_buffer_size: u32,
    _pad1: u32,
    p_allocation_list: *mut c_void,
    allocation_list_size: u32,
    _pad2: u32,
    p_patch_location_list: *mut c_void,
    patch_location_list_size: u32,
    _pad3: u32,
    command_buffer_va: u64,
}

#[repr(C)]
struct D3dddiAllocationInfo {
    h_allocation: u32,
    _pad0: u32,
    p_system_mem: *const c_void,
    p_private_driver_data: *mut c_void,
    private_driver_data_size: u32,
    vid_pn_source_id: u32,
    flags: u32,
    _pad1: u32,
    // The runtime may access the ALLOCATIONINFO2 tail.
    gpu_va: u64,
    reserved: [usize; 6],
}

#[repr(C)]
struct D3dddiCbAllocate {
    p_private_driver_data: *const c_void,
    private_driver_data_size: u32,
    _pad0: u32,
    h_resource: usize,
    h_km_resource: u32,
    num_allocations: u32,
    p_allocation_info: *mut D3dddiAllocationInfo,
}

#[repr(C)]
struct D3dddiCbDeallocate {
    h_resource: usize,
    num_allocations: u32,
    _pad0: u32,
    handle_list: *const u32,
}

#[repr(C)]
struct D3dddiCbLock {
    h_allocation: u32,
    private_driver_data: u32,
    num_pages: u32,
    _pad0: u32,
    p_pages: *const u32,
    p_data: *mut u8,
    flags: u32,
    _pad1: u32,
    gpu_va: u64,
}

#[repr(C)]
struct D3dddiCbUnlock {
    num_allocations: u32,
    _pad0: u32,
    ph_allocations: *const u32,
}

#[repr(C)]
struct DxgiDdiCbPresent {
    h_src_allocation: u32,
    h_dst_allocation: u32,
    p_dxgi_context: usize,
    h_context: usize,
    broadcast_context_count: u32,
    _pad0: u32,
    broadcast_context: [usize; 64],
    broadcast_src: *const u32,
    broadcast_dst: *const u32,
    private_size: u32,
    private_data: *const c_void,
    optimize_composition: u8,
    override_valid: i32,
    interval: u32,
}

#[repr(C)]
struct D3dddiCbSetDisplayMode {
    h_primary_allocation: u32,
    private_driver_format_attribute: u32,
}

// D3DDDI_DEVICECALLBACKS, through the context pair. Keep the callbacks typed:
// a missing runtime entry must fail the operation before we detach its handles.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct KmDeviceCallbacks {
    allocate: Option<unsafe extern "win64" fn(usize, *mut D3dddiCbAllocate) -> i32>,
    deallocate: Option<unsafe extern "win64" fn(usize, *const D3dddiCbDeallocate) -> i32>,
    set_priority: Option<unsafe extern "win64" fn(usize, *const KmAllocationList) -> i32>,
    residency: Option<unsafe extern "win64" fn(usize, *const KmAllocationList) -> i32>,
    set_display_mode: Option<unsafe extern "win64" fn(usize, *mut D3dddiCbSetDisplayMode) -> i32>,
    _present: usize,
    render: Option<unsafe extern "win64" fn(usize, *mut D3dddiCbRender) -> i32>,
    lock: Option<unsafe extern "win64" fn(usize, *mut D3dddiCbLock) -> i32>,
    unlock: Option<unsafe extern "win64" fn(usize, *const D3dddiCbUnlock) -> i32>,
    escape: Option<unsafe extern "win64" fn(usize, *const D3dddiCbEscape) -> i32>,
    _overlays: [usize; 4],
    create: Option<unsafe extern "win64" fn(usize, *mut D3dddiCbCreateContext) -> i32>,
    destroy: Option<unsafe extern "win64" fn(usize, *const usize) -> i32>,
}

type PresentCb = unsafe extern "win64" fn(usize, *mut DxgiDdiCbPresent) -> i32;

#[derive(Clone, Copy, Default)]
struct KmCallbacks {
    rt: usize,
    rt_adapter: usize,
    kmt: KmDeviceCallbacks,
    present: Option<PresentCb>,
}

impl KmCallbacks {
    fn supports_present(self) -> bool {
        self.rt != 0
            && self.kmt.allocate.is_some()
            && self.kmt.deallocate.is_some()
            && self.kmt.lock.is_some()
            && self.kmt.unlock.is_some()
            && self.kmt.create.is_some()
            && self.kmt.destroy.is_some()
            && self.present.is_some()
    }

    unsafe fn free(self, handle: u32) {
        if handle != 0
            && let Some(free) = self.kmt.deallocate
        {
            let args = D3dddiCbDeallocate {
                h_resource: 0,
                num_allocations: 1,
                _pad0: 0,
                handle_list: &handle,
            };
            unsafe { free(self.rt, &args) };
        }
    }

    unsafe fn free_resource(self, hrt_res: usize) {
        if hrt_res != 0
            && let Some(free) = self.kmt.deallocate
        {
            let args = D3dddiCbDeallocate {
                h_resource: hrt_res,
                num_allocations: 0,
                _pad0: 0,
                handle_list: ptr::null(),
            };
            unsafe { free(self.rt, &args) };
        }
    }

    unsafe fn destroy(self, ctx: usize) {
        if ctx != 0
            && let Some(destroy) = self.kmt.destroy
        {
            unsafe { destroy(self.rt, &ctx) };
        }
    }
}

#[repr(C)]
struct DxgiPresentArgs {
    device: *const c_void,
    src: *const c_void,
    src_index: u32,
    dst: *const c_void,
    dst_index: u32,
    dxgi_context: usize,
    flags: u32,
    interval: u32,
}

fn frame_bytes(w: u32, h: u32) -> Option<u32> {
    // Same 2D dimension limit as the miniport. Its page-rounded size is a u32.
    if !(1..=16384).contains(&w) || !(1..=16384).contains(&h) {
        return None;
    }
    w.checked_mul(h)?.checked_mul(4)
}

struct DisplayAttachment<'a> {
    gl: &'a Gl11Backend,
    target: u32,
}

impl Drop for DisplayAttachment<'_> {
    fn drop(&mut self) {
        // Don't let an inactive framebuffer keep a destroyed swapchain image alive.
        unsafe {
            (self.gl.fbo_tex_2d)(self.target, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, 0, 0);
            (self.gl.bind_fbo)(self.target, 0);
        }
    }
}

struct PresentSurface {
    resource: u64,
    index: u32,
    width: u32,
    height: u32,
    handle: u32,
    shared: bool,
    /// How the kernel allocation stores pixels, and its row pitch.
    pixels: GlFormatInfo,
    pitch: u32,
}

/// The format of the allocations a present makes itself (D3DDDIFMT_A8R8G8B8).
const PRESENT_BGRA: GlFormatInfo =
    GlFormatInfo::uncompressed(GL_RGBA8, GL_BGRA, GL_UNSIGNED_BYTE, 4);

impl PresentSurface {
    fn describe(dev: &D3d11Device, resource: u64, index: u32) -> Result<Self, i32> {
        let res = dev.resources.get(&resource).ok_or(E_INVALIDARG)?;
        let sr = res.subresources.get(index as usize).ok_or(E_INVALIDARG)?;
        frame_bytes(sr.width, sr.height).ok_or(E_INVALIDARG)?;
        let info = dxgi_format_to_gl(res.format, res.bind_flags);
        if res.dim != 3 || info.is_depth || info.is_integer || info.is_compressed {
            return Err(E_NOTIMPL);
        }
        let shared = res.hrt_res != 0 && res.km_resource != 0;
        // CreateResource allocated a shared buffer in the resource's own format, and the
        // compositor opens it as that.
        let (pixels, pitch) = if shared && sr.km_alloc != 0 {
            (info, res.km_pitch.max(sr.row_pitch))
        } else {
            (PRESENT_BGRA, sr.width * PRESENT_BGRA.bpp)
        };
        Ok(Self {
            resource,
            index,
            width: sr.width,
            height: sr.height,
            handle: 0,
            shared,
            pixels,
            pitch,
        })
    }

    fn row_bytes(&self) -> usize {
        self.width as usize * self.pixels.bpp as usize
    }

    /// 32-bit words of a frame in the readback buffer, whose rows are tightly packed.
    fn frame_words(&self) -> usize {
        (self.row_bytes() * self.height as usize).div_ceil(4)
    }

    fn swap_handle(&mut self, dev: &mut D3d11Device) {
        // A nested DestroyResource leaves no slot. The plan retains ownership.
        if let Some(sr) = dev
            .resources
            .get_mut(&self.resource)
            .and_then(|res| res.subresources.get_mut(self.index as usize))
        {
            core::mem::swap(&mut self.handle, &mut sr.km_alloc);
        }
    }

    fn readback(
        &self,
        gl: &Gl11Backend,
        res: &mut D3d11Resource,
        pixels: &mut Vec<u32>,
    ) -> Result<(), i32> {
        if res.sample_count != 1 {
            return Err(E_NOTIMPL);
        }
        let words = self.frame_words();
        if words > pixels.len() {
            pixels
                .try_reserve(words - pixels.len())
                .map_err(|_| E_FAIL)?;
        }
        pixels.resize(words, 0);
        let _read = self.attach(gl, res, GL_READ_FRAMEBUFFER)?;
        // Our vertex shaders invert Y, so row zero already represents the top.
        unsafe {
            (gl.pixel_store_i)(GL_PACK_ALIGNMENT, 1);
            (gl.read_pixels)(
                0,
                0,
                self.width as i32,
                self.height as i32,
                self.pixels.format,
                self.pixels.ty,
                pixels.as_mut_ptr().cast(),
            );
            let err = (gl.get_error)();
            if err != 0 {
                eprintln!("[glassbone-d3d11] pixel readback failed (GL={err:#x})");
                return Err(E_FAIL);
            }
        }
        if matches!(res.format, 88 | 92 | 93) {
            // Texture swizzles do not apply to framebuffer reads of BGRX.
            for pixel in pixels {
                *pixel |= 0xff00_0000;
            }
        }
        Ok(())
    }

    fn attach<'a>(
        &self,
        gl: &'a Gl11Backend,
        res: &mut D3d11Resource,
        target: u32,
    ) -> Result<DisplayAttachment<'a>, i32> {
        sync_resource_to_gl(gl, res);
        if res.gl_tex == 0 {
            return Err(E_FAIL);
        }
        let (mip, layer) = res.split_subresource(self.index);
        let fbo = gl.present_fbos[usize::from(target == GL_DRAW_FRAMEBUFFER)];
        if fbo == 0 {
            return Err(E_FAIL);
        }
        unsafe { (gl.bind_fbo)(target, fbo) };
        let attachment = DisplayAttachment { gl, target };
        attach_fbo_view_slice(gl, target, GL_COLOR_ATTACHMENT0, res, mip, layer);
        let status = unsafe { (gl.check_framebuffer)(target) };
        if status != 0x8cd5 {
            // GL_FRAMEBUFFER_COMPLETE
            eprintln!(
                "[glassbone-d3d11] incomplete display framebuffer (target={target:#x}, status={status:#x})"
            );
            return Err(E_FAIL);
        }
        // Whoever asks for errors next means what comes now, and not what was drawn before.
        const KINDS_OF_ERRORS: usize = 8;
        static SAID: std::sync::Once = std::sync::Once::new();
        for _ in 0..KINDS_OF_ERRORS {
            let error = unsafe { (gl.get_error)() };
            if error == 0 {
                break;
            }
            SAID.call_once(|| {
                eprintln!("[glassbone-d3d11] something was not drawn (GL={error:#x})");
            });
        }
        Ok(attachment)
    }

    unsafe fn allocate(&mut self, cb: KmCallbacks) -> Result<(), i32> {
        if self.handle != 0 {
            return Ok(());
        }
        let alloc = cb.kmt.allocate.ok_or(E_NOTIMPL)?;
        let bytes = frame_bytes(self.width, self.height).ok_or(E_INVALIDARG)?;
        // Glassbone 32-byte GBAL header matching ddi_create_resource.
        let mut layout = [
            GB_WDDM_ALLOC_MAGIC,
            bytes,
            self.width,
            self.height,
            self.width * 4,
            21, // D3DDDIFMT_A8R8G8B8
            0,
            0,
        ];
        let mut info = D3dddiAllocationInfo {
            p_private_driver_data: layout.as_mut_ptr().cast(),
            private_driver_data_size: core::mem::size_of_val(&layout) as u32,
            // The remaining ABI fields are scalar flags, output handles and raw pointers.
            ..unsafe { core::mem::zeroed() }
        };
        let mut args = D3dddiCbAllocate {
            num_allocations: 1,
            p_allocation_info: &mut info,
            ..unsafe { core::mem::zeroed() }
        };
        check_callback(unsafe { alloc(cb.rt, &mut args) })?;
        if info.h_allocation == 0 {
            return Err(E_FAIL);
        }
        self.handle = info.h_allocation;
        Ok(())
    }
}

fn check_callback(hr: i32) -> Result<(), i32> {
    if hr == S_OK { Ok(()) } else { Err(hr) }
}

struct KmPresentPlan {
    cb: KmCallbacks,
    ctx: usize,
    src: PresentSurface,
    dst: Option<PresentSurface>,
    unlock_failed: bool,
}

impl KmPresentPlan {
    fn detach(
        dev: &mut D3d11Device,
        mut src: PresentSurface,
        mut dst: Option<PresentSurface>,
    ) -> Self {
        src.swap_handle(dev);
        if let Some(d) = dst.as_mut() {
            d.swap_handle(dev);
        }
        dev.presenting = true;
        Self {
            cb: dev.callbacks,
            ctx: core::mem::take(&mut dev.km_ctx),
            src,
            dst,
            unlock_failed: false,
        }
    }

    fn finish(&mut self, dev: &mut D3d11Device, hr: i32) {
        dev.presenting = false;
        dev.km_ctx = core::mem::take(&mut self.ctx);
        if !self.unlock_failed {
            self.src.swap_handle(dev);
        }
        if let Some(dst) = self.dst.as_mut() {
            dst.swap_handle(dev);
        }
        if hr == S_OK {
            dev.present_frames += 1;
            if dev.present_frames <= 3 || dev.present_frames.is_multiple_of(120) {
                eprintln!(
                    "[glassbone-d3d11] WDDM Present accepted #{} ({}x{}, draws={}, clears={})",
                    dev.present_frames,
                    self.src.width,
                    self.src.height,
                    dev.draw_calls,
                    dev.clear_calls
                );
            }
        }
    }

    unsafe fn release(&mut self) {
        unsafe {
            let src_handle = core::mem::take(&mut self.src.handle);
            if !self.src.shared {
                self.cb.free(src_handle);
            }
            if let Some(dst) = self.dst.as_mut() {
                let dst_handle = core::mem::take(&mut dst.handle);
                if !dst.shared {
                    self.cb.free(dst_handle);
                }
            }
            self.cb.destroy(core::mem::take(&mut self.ctx));
        }
    }

    // Never invoke Linux syscalls here. Windows callbacks run with syscall dispatch enabled.
    unsafe fn submit(&mut self, dxgi_ctx: usize, pixels: &[u32]) -> Result<(), i32> {
        if dxgi_ctx == 0 || pixels.len() != self.src.frame_words() {
            return Err(E_INVALIDARG);
        }
        let cb = self.cb;
        if !cb.supports_present() {
            return Err(E_NOTIMPL);
        }
        if self.ctx == 0 {
            let create = cb.kmt.create.ok_or(E_NOTIMPL)?;
            let mut args = D3dddiCbCreateContext {
                engine_affinity: 1,
                ..unsafe { core::mem::zeroed() }
            };
            check_callback(unsafe { create(cb.rt, &mut args) })?;
            if args.h_context == 0 {
                return Err(E_FAIL);
            }
            self.ctx = args.h_context;
        }
        unsafe { self.src.allocate(cb) }?;
        if let Some(dst) = self.dst.as_mut() {
            unsafe { dst.allocate(cb) }?;
        }

        let lock = cb.kmt.lock.ok_or(E_NOTIMPL)?;
        let unlock = cb.kmt.unlock.ok_or(E_NOTIMPL)?;
        let mut mapping = D3dddiCbLock {
            h_allocation: self.src.handle,
            // D3DDDICB_LOCKFLAGS.WriteOnly | LockEntire. No page list and
            // no IgnoreSync: the previous DMA may still be reading this slot.
            flags: (1 << 1) | (1 << 4),
            ..unsafe { core::mem::zeroed() }
        };
        check_callback(unsafe { lock(cb.rt, &mut mapping) })?;
        if mapping.h_allocation != 0 {
            self.src.handle = mapping.h_allocation;
        }
        let valid = mapping.h_allocation != 0 && !mapping.p_data.is_null();
        if valid {
            let (row, pitch) = (self.src.row_bytes(), self.src.pitch as usize);
            for y in 0..self.src.height as usize {
                unsafe {
                    ptr::copy_nonoverlapping(
                        pixels.as_ptr().cast::<u8>().add(y * row),
                        mapping.p_data.add(y * pitch),
                        row,
                    );
                }
            }
        }
        let args = D3dddiCbUnlock {
            num_allocations: 1,
            _pad0: 0,
            ph_allocations: &self.src.handle,
        };
        let hr = unsafe { unlock(cb.rt, &args) };
        if hr != S_OK {
            // Never recycle an allocation whose mapping may still be active.
            self.unlock_failed = true;
            return Err(hr);
        }
        if !valid {
            return Err(E_FAIL);
        }
        let present = cb.present.ok_or(E_NOTIMPL)?;
        let mut args = DxgiDdiCbPresent {
            h_src_allocation: self.src.handle,
            h_dst_allocation: self.dst.as_ref().map_or(0, |dst| dst.handle),
            p_dxgi_context: dxgi_ctx,
            h_context: self.ctx,
            ..unsafe { core::mem::zeroed() }
        };
        check_callback(unsafe { present(cb.rt, &mut args) })
    }
}

#[repr(C)]
struct DxgiPresentSurface {
    h_surface: *const c_void,
    sub_index: u32,
    _pad: u32,
}

#[repr(C)]
struct DxgiPresent1Args {
    device: *const c_void,
    ph_surfaces: *const DxgiPresentSurface,
    surfaces_to_present: u32,
    _pad0: u32,
    dst: *const c_void,
    dst_index: u32,
    _pad1: u32,
    dxgi_context: usize,
    flags: u32,
    interval: u32,
    reserved: u32,
    _pad2: u32,
    p_dirty_rects: *const c_void,
    dirty_rects: u32,
    _pad3: u32,
}

unsafe fn dxgi_present_impl(guard: SudGuard, args: &DxgiPresentArgs) -> i32 {
    let trace = crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0;
    if args.dxgi_context == 0 {
        if trace {
            eprintln!("[glassbone-d3d11] dxgi_ddi_present(ctx=0) -> E_INVALIDARG");
        }
        return E_INVALIDARG;
    }
    if !crate::runtime::kernel_win32k_active() {
        if trace {
            eprintln!("[glassbone-d3d11] dxgi_ddi_present(no-w32k) -> E_NOTIMPL");
        }
        return E_NOTIMPL;
    }
    let dev_id = unsafe { read_drv_id(args.device) };
    let src_id = unsafe { read_drv_id(args.src) };
    let dst_id = unsafe { read_drv_id(args.dst) };
    if trace {
        eprintln!(
            "[glassbone-d3d11] dxgi_ddi_present(dev=0x{dev_id:x}, src=0x{src_id:x}[{}], dst=0x{dst_id:x}[{}], ctx=0x{:x}, flg=0x{:x}, int={})",
            args.src_index, args.dst_index, args.dxgi_context, args.flags, args.interval
        );
    }
    let result: Result<_, (i32, &'static str)> = with_umd11(|st| {
        ensure_gl(st).ok_or((E_FAIL, "ensure_gl"))?;
        let gl = st.gl.as_ref().ok_or((E_FAIL, "gl_none"))?;
        let dev = st
            .devices
            .get_mut(&dev_id)
            .ok_or((E_INVALIDARG, "no_dev"))?;
        if dev.presenting {
            return Err((E_FAIL, "presenting"));
        }
        if !dev.callbacks.supports_present() {
            return Err((E_NOTIMPL, "no_cb"));
        }
        let src = PresentSurface::describe(dev, src_id, args.src_index)
            .map_err(|hr| (hr, "src_describe"))?;
        let dst = if args.dst.is_null() {
            // Unknown destinations must be resolved by the kernel.
            None
        } else {
            if src_id == dst_id && args.src_index == args.dst_index {
                return Err((E_INVALIDARG, "same_src_dst"));
            }
            let dst = PresentSurface::describe(dev, dst_id, args.dst_index)
                .map_err(|hr| (hr, "dst_describe"))?;
            if dev.resources[&dst_id].sample_count != 1 {
                return Err((E_NOTIMPL, "dst_msaa"));
            }
            Some(dst)
        };
        let res = dev
            .resources
            .get_mut(&src_id)
            .ok_or((E_INVALIDARG, "no_src"))?;
        src.readback(gl, res, &mut dev.readback_buf)
            .map_err(|hr| (hr, "readback"))?;
        Ok((
            KmPresentPlan::detach(dev, src, dst),
            core::mem::take(&mut dev.readback_buf),
        ))
    });
    let (mut plan, pixels) = match result {
        Ok(value) => value,
        Err((hr, why)) => {
            if trace {
                eprintln!("[glassbone-d3d11] dxgi_ddi_present prepare({why}) -> 0x{hr:08x}");
            }
            return hr;
        }
    };
    drop(guard);
    let hr = unsafe { plan.submit(args.dxgi_context, &pixels) }
        .err()
        .unwrap_or(S_OK);
    let guard = SudGuard::enter();
    if trace && hr != S_OK {
        eprintln!("[glassbone-d3d11] dxgi_ddi_present submit -> 0x{hr:08x}");
    }
    with_umd11(|st| {
        if let Some(dev) = st.devices.get_mut(&dev_id) {
            plan.finish(dev, hr);
            dev.readback_buf = pixels;
        }
    });
    drop(guard);
    unsafe { plan.release() };
    hr
}

unsafe extern "win64" fn dxgi_ddi_present(p_args: *const DxgiPresentArgs) -> i32 {
    let guard = SudGuard::enter();
    let Some(args) = (unsafe { p_args.as_ref() }) else {
        if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
            eprintln!("[glassbone-d3d11] dxgi_ddi_present(null) -> E_INVALIDARG");
        }
        return E_INVALIDARG;
    };
    unsafe { dxgi_present_impl(guard, args) }
}

unsafe extern "win64" fn dxgi_ddi_present1(p_args: *const DxgiPresent1Args) -> i32 {
    let mut guard = SudGuard::enter();
    let Some(args) = (unsafe { p_args.as_ref() }) else {
        if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
            eprintln!("[glassbone-d3d11] dxgi_ddi_present1(null) -> E_INVALIDARG");
        }
        return E_INVALIDARG;
    };
    if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        let dev_id = unsafe { read_drv_id(args.device) };
        let dst_id = unsafe { read_drv_id(args.dst) };
        eprintln!(
            "[glassbone-d3d11] dxgi_ddi_present1(dev=0x{dev_id:x}, surfs={}, ph={:p}, dst=0x{dst_id:x}, ctx=0x{:x}, flg=0x{:x}, int={})",
            args.surfaces_to_present,
            args.ph_surfaces,
            args.dxgi_context,
            args.flags,
            args.interval
        );
        if (args.flags & 0x2) != 0 {
            eprintln!(
                "[glassbone-d3d11] WARNING dxgi_ddi_present1 Flip flag not yet fully handled (flags=0x{:x})",
                args.flags
            );
        }
    }
    if args.surfaces_to_present == 0 || args.ph_surfaces.is_null() {
        return E_INVALIDARG;
    }
    let surfaces =
        unsafe { core::slice::from_raw_parts(args.ph_surfaces, args.surfaces_to_present as usize) };
    let surf = &surfaces[0];
    // DirectComposition names every surface that a frame has changed. The kernel presents the first
    // one; the others have to be complete in memory by then.
    if surfaces.len() > 1 {
        let others: Vec<u64> = surfaces[1..]
            .iter()
            .map(|s| unsafe { read_drv_id(s.h_surface) })
            .collect();
        guard = unsafe { hand_over_shared(guard, args.device, Some(&others)) };
    }
    let legacy = DxgiPresentArgs {
        device: args.device,
        src: surf.h_surface,
        src_index: surf.sub_index,
        dst: args.dst,
        dst_index: args.dst_index,
        dxgi_context: args.dxgi_context,
        flags: args.flags,
        interval: args.interval,
    };
    unsafe { dxgi_present_impl(guard, &legacy) }
}

unsafe extern "win64" fn dxgi_ddi_not_impl(_p_args: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    E_NOTIMPL
}

unsafe extern "win64" fn dxgi_ddi_offer_resources(_p_args: *const c_void) -> i32 {
    let _g = SudGuard::enter();
    static CNT: AtomicU64 = AtomicU64::new(0);
    if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
        && CNT.fetch_add(1, Ordering::Relaxed) < 40
    {
        eprintln!("[glassbone-d3d11] dxgi_ddi_offer_resources -> S_OK");
    }
    S_OK
}

unsafe extern "win64" fn dxgi_ddi_reclaim_resources(p_args: *mut u8) -> i32 {
    let _g = SudGuard::enter();
    static CNT: AtomicU64 = AtomicU64::new(0);
    if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
        && CNT.fetch_add(1, Ordering::Relaxed) < 40
    {
        eprintln!("[glassbone-d3d11] dxgi_ddi_reclaim_resources");
    }
    if p_args.is_null() {
        return E_INVALIDARG;
    }
    let p_discarded = unsafe { *(p_args.add(16) as *const *mut i32) };
    let count = unsafe { *(p_args.add(24) as *const u32) };
    if !p_discarded.is_null() {
        for i in 0..(count as usize).min(4096) {
            unsafe { *p_discarded.add(i) = 0 };
        }
    }
    S_OK
}

unsafe extern "win64" fn dxgi_ddi_get_mpo_caps(p_args: *mut u8) -> i32 {
    let _g = SudGuard::enter();
    if p_args.is_null() {
        return E_INVALIDARG;
    }
    let vidpn = unsafe { *(p_args.add(8) as *const u32) };
    unsafe {
        // DXGI_DDI_ARG_GETMULTIPLANEOVERLAYCAPS: +12 MaxPlanes, +16 NumCapabilityGroups.
        *(p_args.add(12) as *mut u32) = 0;
        *(p_args.add(16) as *mut u32) = 0;
    }
    static CNT: AtomicU64 = AtomicU64::new(0);
    if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
        && CNT.fetch_add(1, Ordering::Relaxed) < 40
    {
        eprintln!(
            "[glassbone-d3d11] dxgi_ddi_get_mpo_caps(vidpn={vidpn}, max_planes=0, num_groups=0) -> S_OK"
        );
    }
    S_OK
}

unsafe extern "win64" fn dxgi_ddi_check_present_duration_support(p_args: *mut u8) -> i32 {
    let _g = SudGuard::enter();
    if p_args.is_null() {
        return E_INVALIDARG;
    }
    let (vidpn, desired) = unsafe {
        (
            *(p_args.add(8) as *const u32),
            *(p_args.add(12) as *const u32),
        )
    };
    unsafe {
        *(p_args.add(16) as *mut u32) = 0;
        *(p_args.add(20) as *mut u32) = 0;
    }
    static CNT: AtomicU64 = AtomicU64::new(0);
    if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
        && CNT.fetch_add(1, Ordering::Relaxed) < 40
    {
        eprintln!(
            "[glassbone-d3d11] dxgi_ddi_check_present_duration_support(vidpn={vidpn}, desired={desired}) -> S_OK"
        );
    }
    S_OK
}

unsafe extern "win64" fn dxgi_ddi_get_gamma_caps(p_args: *mut u8) -> i32 {
    let _g = SudGuard::enter();
    static CNT: AtomicU64 = AtomicU64::new(0);
    if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
        && CNT.fetch_add(1, Ordering::Relaxed) < 40
    {
        eprintln!("[glassbone-d3d11] dxgi_ddi_get_gamma_caps");
    }
    if p_args.is_null() {
        return E_INVALIDARG;
    }
    let caps = unsafe { *(p_args.add(8) as *const *mut u8) };
    if caps.is_null() {
        return E_INVALIDARG;
    }
    // No programmable ramp. Only the four fields before the point array are meaningful.
    unsafe { ptr::write_bytes(caps, 0, 16) };
    S_OK
}

#[repr(C)]
struct DxgiSetDisplayModeArgs {
    device: *const c_void,
    resource: *const c_void,
    subresource: u32,
}

unsafe extern "win64" fn dxgi_ddi_set_display_mode(p_args: *const DxgiSetDisplayModeArgs) -> i32 {
    let guard = SudGuard::enter();
    let Some(args) = (unsafe { p_args.as_ref() }) else {
        return E_INVALIDARG;
    };
    let dev_id = unsafe { read_drv_id(args.device) };
    let res_id = unsafe { read_drv_id(args.resource) };
    let job = with_umd11(|st| {
        let dev = st.devices.get(&dev_id).ok_or(E_INVALIDARG)?;
        let res = dev.resources.get(&res_id).ok_or(E_INVALIDARG)?;
        let sr = res
            .subresources
            .get(args.subresource as usize)
            .ok_or(E_INVALIDARG)?;
        if sr.km_alloc == 0 || dev.callbacks.rt == 0 {
            // Windowed presentation allocations without a primary KM allocation cannot be scanned out.
            return Err(E_NOTIMPL);
        }
        let cb_fn = dev.callbacks.kmt.set_display_mode.ok_or(E_NOTIMPL)?;
        Ok((dev.callbacks.rt, cb_fn, sr.km_alloc))
    });
    let (rt, cb_fn, h_alloc) = match job {
        Ok(v) => v,
        Err(hr) => return hr,
    };
    drop(guard);
    let mut cb_args = D3dddiCbSetDisplayMode {
        h_primary_allocation: h_alloc,
        private_driver_format_attribute: 0,
    };
    let hr = unsafe { cb_fn(rt, &mut cb_args) };
    let _guard = SudGuard::enter();
    if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        eprintln!(
            "[glassbone-d3d11] dxgi_ddi_set_display_mode(res=0x{res_id:x}, sub={}, alloc=0x{h_alloc:x}) -> 0x{hr:08x}",
            args.subresource
        );
    }
    hr
}

// SETPRIORITY and QUERYRESIDENCY have the same x64 allocation-list layout.
// Values point to input priorities or output residency values respectively.
#[repr(C)]
struct KmAllocationList {
    resource: usize,
    count: u32,
    handles: *const u32,
    values: *mut u32,
}

#[repr(C)]
struct DxgiPriorityArgs {
    device: *const c_void,
    resource: *const c_void,
    priority: u32,
}

#[repr(C)]
struct DxgiResidencyArgs {
    device: *const c_void,
    resources: *const *const c_void,
    status: *mut u32,
    count: usize,
}

unsafe fn allocation_request(
    device: *const c_void,
    resource: *const c_void,
    priority: Option<u32>,
) -> Result<u32, i32> {
    let guard = SudGuard::enter();
    let dev_id = unsafe { read_drv_id(device) };
    let res_id = unsafe { read_drv_id(resource) };
    let (cb, handles) = with_umd11(|st| {
        let dev = st.devices.get(&dev_id).ok_or(E_INVALIDARG)?;
        let res = dev.resources.get(&res_id).ok_or(E_INVALIDARG)?;
        let handles: Vec<u32> = res
            .subresources
            .iter()
            .filter_map(|s| (s.km_alloc != 0).then_some(s.km_alloc))
            .collect();
        if handles.is_empty() {
            return Ok((None, Vec::new()));
        }
        if dev.callbacks.rt == 0 {
            return Err(E_NOTIMPL);
        }
        Ok((Some(dev.callbacks), handles))
    })?;
    let Some(cb) = cb else {
        // Resources without KM allocations return S_OK (0) for priority
        // and DXGI_DDI_RESIDENCY_FULLY_RESIDENT (1) for residency.
        return Ok(if priority.is_some() { 0 } else { 1 });
    };
    let f = if priority.is_some() {
        cb.kmt.set_priority
    } else {
        cb.kmt.residency
    }
    .ok_or(E_NOTIMPL)?;
    let mut values = vec![priority.unwrap_or_default(); handles.len()];
    let args = KmAllocationList {
        resource: 0,
        count: handles.len() as u32,
        handles: handles.as_ptr(),
        values: values.as_mut_ptr(),
    };
    drop(guard);
    let hr = unsafe { f(cb.rt, &args) };
    let _guard = SudGuard::enter();
    let result = if hr != S_OK {
        Err(hr)
    } else if priority.is_some() {
        Ok(0)
    } else if values.iter().all(|s| (1..=3).contains(s)) {
        values.iter().copied().max().ok_or(E_FAIL)
    } else {
        Err(E_FAIL)
    };
    drop((values, handles));
    result
}

unsafe extern "win64" fn dxgi_ddi_set_resource_priority(p: *const DxgiPriorityArgs) -> i32 {
    let Some(args) = (unsafe { p.as_ref() }) else {
        return E_INVALIDARG;
    };
    let hr = match unsafe { allocation_request(args.device, args.resource, Some(args.priority)) } {
        Ok(_) => S_OK,
        Err(hr) => hr,
    };
    static CNT: AtomicU64 = AtomicU64::new(0);
    if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
        && CNT.fetch_add(1, Ordering::Relaxed) < 40
    {
        let _g = SudGuard::enter();
        let res_id = unsafe { read_drv_id(args.resource) };
        eprintln!(
            "[glassbone-d3d11] dxgi_ddi_set_resource_priority(res=0x{res_id:x}, prio={}) -> 0x{hr:08x}",
            args.priority
        );
    }
    hr
}

unsafe extern "win64" fn dxgi_ddi_query_resource_residency(p: *const DxgiResidencyArgs) -> i32 {
    let Some(args) = (unsafe { p.as_ref() }) else {
        return E_INVALIDARG;
    };
    if args.count == 0 || args.resources.is_null() || args.status.is_null() {
        return E_INVALIDARG;
    }
    let mut worst = 1;
    let mut ret_hr = S_OK;
    for i in 0..args.count {
        let status = match unsafe { allocation_request(args.device, *args.resources.add(i), None) }
        {
            Ok(s) => s,
            Err(hr) => {
                ret_hr = hr;
                break;
            }
        };
        unsafe {
            *args.status.add(i) = status;
        }
        worst = worst.max(status);
    }
    if ret_hr == S_OK {
        ret_hr = match worst {
            3 => 0x0876_0875, // S_NOT_RESIDENT
            2 => 0x0876_0876, // S_RESIDENT_IN_SHARED_MEMORY
            _ => S_OK,
        };
    }
    static CNT: AtomicU64 = AtomicU64::new(0);
    if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0
        && CNT.fetch_add(1, Ordering::Relaxed) < 40
    {
        let _g = SudGuard::enter();
        eprintln!(
            "[glassbone-d3d11] dxgi_ddi_query_resource_residency(count={}) -> 0x{ret_hr:08x}",
            args.count
        );
    }
    ret_hr
}

#[repr(C)]
struct DxgiRotateArgs {
    device: *const c_void,
    resources: *const *const c_void,
    count: u32,
}

unsafe extern "win64" fn dxgi_ddi_rotate_resource_identities(p: *const DxgiRotateArgs) -> i32 {
    let _g = SudGuard::enter();
    if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        eprintln!("[glassbone-d3d11] dxgi_ddi_rotate_resource_identities");
    }
    let Some(args) = (unsafe { p.as_ref() }) else {
        return E_INVALIDARG;
    };
    if args.resources.is_null() || args.count < 2 {
        return E_INVALIDARG;
    }
    let dev_id = unsafe { read_drv_id(args.device) };
    with_umd11(|st| {
        let Some(dev) = st.devices.get_mut(&dev_id) else {
            return E_INVALIDARG;
        };
        if dev.presenting {
            return E_FAIL;
        }
        let count = args.count as usize;
        if count > dev.resources.len() {
            return E_INVALIDARG;
        }
        let mut ids = Vec::with_capacity(count);
        for i in 0..count {
            let id = unsafe { read_drv_id(*args.resources.add(i)) };
            if !dev.resources.contains_key(&id) || ids.contains(&id) {
                return E_INVALIDARG;
            }
            ids.push(id);
        }
        // The handles and views stay keyed by runtime ID. Move the entire
        // backing store left once, including dirty flags, CPU data and WDDM ownership.
        for pair in ids.windows(2) {
            if let [Some(a), Some(b)] = dev.resources.get_disjoint_mut([&pair[0], &pair[1]]) {
                core::mem::swap(a, b);
                // Keep each runtime slot's hRTResource and km_resource bound to its own runtime identity.
                core::mem::swap(&mut a.hrt_res, &mut b.hrt_res);
                core::mem::swap(&mut a.km_resource, &mut b.km_resource);
            }
        }
        S_OK
    })
}

#[repr(C)]
struct DxgiBltArgs {
    device: *const c_void,
    dst: *const c_void,
    dst_index: u32,
    left: u32,
    top: u32,
    right: u32,
    bottom: u32,
    src: *const c_void,
    src_index: u32,
    flags: u32,
    rotate: u32,
}

impl DxgiBltArgs {
    fn filter(&self, src: &PresentSurface, dst: &PresentSurface, samples: u32) -> Result<u32, i32> {
        if self.left >= self.right
            || self.top >= self.bottom
            || self.right > dst.width
            || self.bottom > dst.height
        {
            return Err(E_INVALIDARG);
        }
        if self.rotate > 1 || self.flags & !0x0f != 0 {
            return Err(E_NOTIMPL);
        }
        let stretch = (src.width, src.height) != (self.right - self.left, self.bottom - self.top);
        // GL cannot resolve and stretch in one blit. Never silently copy a
        // different rectangle or leave an intermediate image on the destination.
        if samples > 1 && stretch {
            return Err(E_NOTIMPL);
        }
        Ok(if stretch {
            GL_LINEAR as u32
        } else {
            GL_NEAREST as u32
        })
    }
}

#[repr(C)]
struct DxgiBlt1Args {
    device: *const c_void,
    dst: *const c_void,
    dst_index: u32,
    dst_left: u32,
    dst_top: u32,
    dst_right: u32,
    dst_bottom: u32,
    _pad0: u32,
    src: *const c_void,
    src_index: u32,
    src_left: u32,
    src_top: u32,
    src_right: u32,
    src_bottom: u32,
    flags: u32,
    rotate: u32,
    _pad1: u32,
}

fn dxgi_blt_impl(
    guard: SudGuard,
    args: &DxgiBltArgs,
    src_rect: Option<(u32, u32, u32, u32)>,
) -> i32 {
    let dev_id = unsafe { read_drv_id(args.device) };
    let src_id = unsafe { read_drv_id(args.src) };
    let dst_id = unsafe { read_drv_id(args.dst) };
    if src_id == dst_id {
        return E_INVALIDARG;
    }
    let _g = pull_opened_shared_res(guard, dev_id, src_id);
    let result = with_umd11(|st| {
        ensure_gl(st).ok_or(E_FAIL)?;
        let gl = st.gl.as_ref().ok_or(E_FAIL)?;
        let dev = st.devices.get_mut(&dev_id).ok_or(E_INVALIDARG)?;
        let src = PresentSurface::describe(dev, src_id, args.src_index)?;
        let dst = PresentSurface::describe(dev, dst_id, args.dst_index)?;
        let [Some(src_res), Some(dst_res)] = dev.resources.get_disjoint_mut([&src_id, &dst_id])
        else {
            return Err(E_INVALIDARG);
        };
        if dst_res.sample_count != 1 {
            return Err(E_NOTIMPL);
        }
        let (sl, st_y, sr, sb) = src_rect.unwrap_or((0, 0, src.width, src.height));
        if sl >= sr || st_y >= sb || sr > src.width || sb > src.height {
            return Err(E_INVALIDARG);
        }
        let src_view = PresentSurface {
            width: sr - sl,
            height: sb - st_y,
            ..src
        };
        let filter = args.filter(&src_view, &dst, src_res.sample_count)?;
        let _read = src.attach(gl, src_res, GL_READ_FRAMEBUFFER)?;
        let _draw = dst.attach(gl, dst_res, GL_DRAW_FRAMEBUFFER)?;
        unsafe {
            (gl.disable)(GL_SCISSOR_TEST);
            (gl.disable)(GL_FRAMEBUFFER_SRGB);
            (gl.blit_fbo)(
                sl as i32,
                st_y as i32,
                sr as i32,
                sb as i32,
                args.left as i32,
                args.top as i32,
                args.right as i32,
                args.bottom as i32,
                GL_COLOR_BUFFER_BIT,
                filter,
            );
            let err = (gl.get_error)();
            if err != 0 {
                eprintln!("[glassbone-d3d11] DXGI blit failed (GL={err:#x})");
                return Err(E_FAIL);
            }
        }
        dst_res.mark_subresource_gpu_written(args.dst_index);
        Ok(())
    });
    result.err().unwrap_or(S_OK)
}

unsafe extern "win64" fn dxgi_ddi_blt(p: *const DxgiBltArgs) -> i32 {
    let guard = SudGuard::enter();
    if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        eprintln!("[glassbone-d3d11] dxgi_ddi_blt");
    }
    let Some(args) = (unsafe { p.as_ref() }) else {
        return E_INVALIDARG;
    };
    dxgi_blt_impl(guard, args, None)
}

unsafe extern "win64" fn dxgi_ddi_blt1(p: *const DxgiBlt1Args) -> i32 {
    let guard = SudGuard::enter();
    if crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        eprintln!("[glassbone-d3d11] dxgi_ddi_blt1");
    }
    let Some(args) = (unsafe { p.as_ref() }) else {
        return E_INVALIDARG;
    };
    let legacy = DxgiBltArgs {
        device: args.device,
        dst: args.dst,
        dst_index: args.dst_index,
        left: args.dst_left,
        top: args.dst_top,
        right: args.dst_right,
        bottom: args.dst_bottom,
        src: args.src,
        src_index: args.src_index,
        flags: args.flags,
        rotate: args.rotate,
    };
    dxgi_blt_impl(
        guard,
        &legacy,
        Some((args.src_left, args.src_top, args.src_right, args.src_bottom)),
    )
}

unsafe extern "win64" fn dxgi_ddi_resolve_shared_resource(
    p_args: *const DxgiResolveSharedArgs,
) -> i32 {
    let guard = SudGuard::enter();
    let Some(args) = (unsafe { p_args.as_ref() }) else {
        return E_INVALIDARG;
    };
    let dev_id = unsafe { read_drv_id(args.device) };
    let res_id = unsafe { read_drv_id(args.resource) };
    let job = with_umd11(|st| {
        let gl_ptr = if st.gl.is_some() {
            ensure_gl(st).map(|g| g as *const Gl11Backend)
        } else {
            None
        };
        let dev = st.devices.get_mut(&dev_id).ok_or(E_INVALIDARG)?;
        let cb = dev.callbacks;
        let res = dev.resources.get_mut(&res_id).ok_or(E_INVALIDARG)?;
        if (res.gpu_written || res.subresources.first().is_some_and(|s| s.gpu_written))
            && let Some(gp) = gl_ptr
        {
            readback_resource_from_gl(unsafe { &*gp }, res, 0);
        }
        let fi = dxgi_format_to_gl(res.format, res.bind_flags);
        let Some(sr) = res.subresources.first_mut() else {
            return Ok(None);
        };
        if sr.km_alloc == 0 || sr.data.is_empty() || cb.rt == 0 {
            return Ok(None);
        }
        let rows = if fi.is_compressed {
            sr.height.div_ceil(4).max(1)
        } else {
            sr.height.max(1)
        };
        sr.dirty_km = false;
        Ok(Some((
            cb,
            sr.km_alloc,
            sr.row_pitch,
            res.km_pitch,
            rows,
            sr.data.to_vec(),
        )))
    });
    let Some((cb, mut h_alloc, src_pitch, dst_pitch, rows, bytes)) = (match job {
        Ok(v) => v,
        Err(hr) => return hr,
    }) else {
        return S_OK;
    };
    drop(guard);
    let hr = unsafe { km_lock_copy_out(cb, &mut h_alloc, &bytes, src_pitch, dst_pitch, rows) }
        .err()
        .unwrap_or(S_OK);
    let _guard = SudGuard::enter();
    if hr == S_OK {
        with_umd11(|st| {
            if let Some(dev) = st.devices.get_mut(&dev_id)
                && let Some(res) = dev.resources.get_mut(&res_id)
                && let Some(sr) = res.subresources.first_mut()
            {
                sr.km_alloc = h_alloc;
            }
        });
    }
    drop(bytes);
    hr
}

/* ---------------- Adapter Functions & OpenAdapter10_2 ---------------- */

fn fill_d3d11_device_funcs(dst: *mut usize, iface: u32) {
    if dst.is_null() {
        return;
    }
    let major = iface >> 16;
    let minor = iface & 0xFFFF;
    let is_11_1 = major > 11 || (major == 11 && minor >= 14);
    let is_wddm1_3 = major > 11 || (major == 11 && minor >= 16);
    let count = if is_wddm1_3 {
        164usize
    } else if is_11_1 {
        155usize
    } else if major >= 11 {
        150usize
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
        set(
            1,
            if is_11_1 {
                ddi_vs_set_cbs_11_1 as *const () as usize
            } else {
                ddi_vs_set_cbs as *const () as usize
            },
        );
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
        set(
            13,
            if is_11_1 {
                ddi_ps_set_cbs_11_1 as *const () as usize
            } else {
                ddi_ps_set_cbs as *const () as usize
            },
        );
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
        set(
            30,
            if major >= 11 {
                ddi_set_render_targets_11 as *const () as usize
            } else {
                ddi_set_render_targets_10 as *const () as usize
            },
        );
        set(33, ddi_set_blend_state as *const () as usize);
        set(34, ddi_set_ds_state as *const () as usize);
        set(35, ddi_set_rast_state as *const () as usize);
        set(36, ddi_query_end as *const () as usize);
        set(37, ddi_query_begin as *const () as usize);
        set(38, ddi_resource_copy_region as *const () as usize);
        set(39, ddi_resource_update_subresource_up as *const () as usize);
        set(42, ddi_set_viewports as *const () as usize);
        set(43, ddi_set_scissor_rects as *const () as usize);
        set(44, ddi_clear_rtv as *const () as usize);
        set(45, ddi_clear_dsv as *const () as usize);
        set(46, ddi_set_predication as *const () as usize);
        set(47, ddi_query_get_data as *const () as usize);
        set(
            48,
            if is_11_1 {
                ddi_flush_11_1 as *const () as usize
            } else {
                ddi_flush as *const () as usize
            },
        );
        set(49, ddi_gen_mips as *const () as usize);
        set(50, ddi_resource_copy as *const () as usize);
        set(51, ddi_resolve_subresource as *const () as usize);
        set(52, ddi_resource_map as *const () as usize);
        set(53, ddi_resource_unmap as *const () as usize);
        set(54, ddi_resource_is_staging_busy as *const () as usize);
        set(56, ddi_calc_private_8 as *const () as usize);
        set(57, ddi_calc_private_8 as *const () as usize);
        set(58, ddi_create_resource as *const () as usize);
        set(59, ddi_open_resource as *const () as usize);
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
        set(
            74,
            if is_11_1 {
                ddi_create_blend_state_11_1 as *const () as usize
            } else {
                ddi_create_blend_state as *const () as usize
            },
        );
        set(75, ddi_destroy_blend_state as *const () as usize);
        set(76, ddi_calc_private_8 as *const () as usize);
        set(77, ddi_create_ds_state as *const () as usize);
        set(78, ddi_destroy_ds_state as *const () as usize);
        set(79, ddi_calc_private_8 as *const () as usize);
        set(80, ddi_create_rast_state as *const () as usize);
        set(81, ddi_destroy_rast_state as *const () as usize);
        set(82, ddi_calc_private_shader as *const () as usize);
        set(
            83,
            if is_11_1 {
                ddi_create_vertex_shader_11_1 as *const () as usize
            } else {
                ddi_create_vertex_shader as *const () as usize
            },
        );
        set(
            85,
            if is_11_1 {
                ddi_create_pixel_shader_11_1 as *const () as usize
            } else {
                ddi_create_pixel_shader as *const () as usize
            },
        );
        set(86, ddi_calc_private_gs_so as *const () as usize);
        set(88, ddi_destroy_shader as *const () as usize);
        set(89, ddi_calc_private_8 as *const () as usize);
        set(90, ddi_create_sampler as *const () as usize);
        set(91, ddi_destroy_sampler as *const () as usize);
        set(92, ddi_calc_private_8 as *const () as usize);
        set(93, ddi_create_query as *const () as usize);
        set(94, ddi_destroy_query as *const () as usize);
        set(95, ddi_check_format_support as *const () as usize);
        set(
            96,
            if is_wddm1_3 {
                ddi_check_msaa_quality_1_3 as *const () as usize
            } else {
                ddi_check_msaa_quality as *const () as usize
            },
        );
        set(97, ddi_check_counter_info as *const () as usize);
        set(99, ddi_destroy_device as *const () as usize);
        set(101, ddi_resource_copy as *const () as usize);
        set(102, ddi_resource_copy_region as *const () as usize);
        set(
            103,
            ddi_draw_indexed_instanced_indirect as *const () as usize,
        );
        set(104, ddi_draw_instanced_indirect as *const () as usize);
        set(116, ddi_check_deferred_handle_sizes as *const () as usize);
        set(117, ddi_calc_deferred_handle_size as *const () as usize);
        set(118, ddi_calc_private_deferred_ctx as *const () as usize);
        set(121, ddi_calc_private_8 as *const () as usize);
        set(124, ddi_calc_private_shader as *const () as usize);
        set(125, ddi_ps_set_shader as *const () as usize);
        set(126, ddi_vs_set_shader as *const () as usize);
        set(130, ddi_cs_set_shader as *const () as usize);
        set(131, ddi_create_compute_shader as *const () as usize);
        set(132, ddi_cs_set_shader as *const () as usize);
        set(133, ddi_cs_set_srvs as *const () as usize);
        set(134, ddi_cs_set_samplers as *const () as usize);
        set(
            135,
            if is_11_1 {
                ddi_cs_set_cbs_11_1 as *const () as usize
            } else {
                ddi_cs_set_cbs as *const () as usize
            },
        );
        set(136, ddi_calc_private_8 as *const () as usize);
        set(137, ddi_create_uav as *const () as usize);
        set(138, ddi_destroy_uav as *const () as usize);
        set(139, ddi_clear_uav_uint as *const () as usize);
        set(140, ddi_clear_uav_float as *const () as usize);
        set(141, ddi_cs_set_uavs as *const () as usize);
        set(142, ddi_dispatch as *const () as usize);
        set(143, ddi_dispatch_indirect as *const () as usize);
        set(144, ddi_set_resource_min_lod as *const () as usize);
        if is_11_1 {
            set(150, ddi_noop as *const () as usize);
            set(151, ddi_noop as *const () as usize);
            set(152, ddi_resource_map as *const () as usize);
            set(153, ddi_check_direct_flip_support as *const () as usize);
            set(154, ddi_clear_view as *const () as usize);
        }
        if is_wddm1_3 {
            set(155, ddi_noop as *const () as usize);
            set(156, ddi_noop as *const () as usize);
            set(157, ddi_noop as *const () as usize);
            set(158, ddi_noop as *const () as usize);
            set(159, ddi_noop as *const () as usize);
            set(160, ddi_noop as *const () as usize);
            set(161, ddi_noop as *const () as usize);
            set(162, ddi_noop as *const () as usize);
            set(163, ddi_noop as *const () as usize);
        }
    }
}

fn fill_dxgi_base_funcs(dst: *mut usize, iface: u32) {
    if dst.is_null() {
        return;
    }
    let major = iface >> 16;
    let minor = iface & 0xFFFF;
    let is_11_1 = major > 11 || (major == 11 && minor >= 14);
    let is_wddm1_3 = major > 11 || (major == 11 && minor >= 16);
    unsafe {
        *dst = dxgi_ddi_present as *const () as usize;
        *dst.add(1) = dxgi_ddi_get_gamma_caps as *const () as usize;
        *dst.add(2) = dxgi_ddi_set_display_mode as *const () as usize;
        *dst.add(3) = dxgi_ddi_set_resource_priority as *const () as usize;
        *dst.add(4) = dxgi_ddi_query_resource_residency as *const () as usize;
        *dst.add(5) = dxgi_ddi_rotate_resource_identities as *const () as usize;
        *dst.add(6) = dxgi_ddi_blt as *const () as usize;
        // DXGI_DDI_BASE_FUNCTIONS (D3D10.0) has 7 slots; pfnResolveSharedResource
        // was added in DXGI1_1_DDI_BASE_FUNCTIONS (D3D10.1 / D3D11.0).
        if major >= 11 || minor >= 1 {
            *dst.add(7) = dxgi_ddi_resolve_shared_resource as *const () as usize;
        }
        // DXGI1_2_DDI_BASE_FUNCTIONS (D3D11.1): slots 8..14.
        if is_11_1 {
            *dst.add(8) = dxgi_ddi_blt1 as *const () as usize;
            *dst.add(9) = dxgi_ddi_offer_resources as *const () as usize;
            *dst.add(10) = dxgi_ddi_reclaim_resources as *const () as usize;
            *dst.add(11) = dxgi_ddi_get_mpo_caps as *const () as usize;
            *dst.add(12) = dxgi_ddi_not_impl as *const () as usize;
            *dst.add(13) = dxgi_ddi_not_impl as *const () as usize;
            *dst.add(14) = dxgi_ddi_not_impl as *const () as usize;
        }
        // DXGI1_3_DDI_BASE_FUNCTIONS (WDDM 1.3): slots 15..17.
        if is_wddm1_3 {
            *dst.add(15) = dxgi_ddi_not_impl as *const () as usize;
            *dst.add(16) = dxgi_ddi_present1 as *const () as usize;
            *dst.add(17) = dxgi_ddi_check_present_duration_support as *const () as usize;
        }
    }
}

unsafe extern "win64" fn adapter_calc_private_device_size(
    _hadapter: usize,
    _p_data: *const u8,
) -> usize {
    let _g = SudGuard::enter();
    8
}

unsafe extern "win64" fn adapter_create_device(hadapter: usize, p_create: *mut u8) -> i32 {
    let guard = SudGuard::enter();
    if p_create.is_null() {
        return E_INVALIDARG;
    }
    let h_rt_dev = unsafe { *(p_create as *const usize) };
    let iface = unsafe { *(p_create.add(8) as *const u32) };
    let version = unsafe { *(p_create.add(12) as *const u32) };
    let kt_cbs = unsafe { *(p_create.add(16) as *const *const usize) };
    let dev_funcs = unsafe { *(p_create.add(24) as *const *mut usize) };
    let h_drv_dev = unsafe { *(p_create.add(32) as *const *mut c_void) };
    let dxgi_cbs = unsafe { *(p_create.add(40) as *const *const usize) };
    let dxgi_funcs = unsafe { *(p_create.add(48) as *const *mut usize) };

    if h_drv_dev.is_null() || dev_funcs.is_null() {
        return E_INVALIDARG;
    }
    let mut create_ctx_job: Option<(u64, KmCallbacks)> = None;
    let hr = with_umd11(|st| {
        if ensure_gl(st).is_none() {
            return E_FAIL;
        }
        let dev_id = alloc_id();
        unsafe { write_drv_id(h_drv_dev, dev_id) };
        fill_d3d11_device_funcs(dev_funcs, iface);
        fill_dxgi_base_funcs(dxgi_funcs, iface);
        let mut dev = D3d11Device::new();
        dev.iface_major = iface >> 16;
        dev.callbacks.rt = h_rt_dev;
        dev.callbacks.rt_adapter = st.adapters.get(&hadapter).copied().unwrap_or(0);
        if !kt_cbs.is_null() {
            dev.callbacks.kmt = unsafe { *kt_cbs.cast::<KmDeviceCallbacks>() };
        }
        if !dxgi_cbs.is_null() {
            dev.callbacks.present = unsafe { *dxgi_cbs.cast::<Option<PresentCb>>() };
        }
        if crate::runtime::kernel_win32k_active()
            && dev.callbacks.rt != 0
            && dev.callbacks.kmt.create.is_some()
        {
            create_ctx_job = Some((dev_id, dev.callbacks));
        }
        eprintln!(
            "[glassbone-d3d11] CreateDevice(iface=0x{iface:08x}, ver=0x{version:08x}) -> dev_id=0x{dev_id:x} (rt=0x{h_rt_dev:x}, rt_adp=0x{:x}, kt={kt_cbs:?}, dxgi_cb={dxgi_cbs:?})",
            dev.callbacks.rt_adapter
        );
        st.devices.insert(dev_id, dev);
        S_OK
    });
    if hr == S_OK
        && let Some((dev_id, cb)) = create_ctx_job
        && let Some(create) = cb.kmt.create
    {
        drop(guard);
        let mut ctx_args = D3dddiCbCreateContext {
            engine_affinity: 1,
            ..unsafe { core::mem::zeroed() }
        };
        let ctx_hr = unsafe { create(cb.rt, &mut ctx_args) };
        let _guard = SudGuard::enter();
        if ctx_hr == S_OK && ctx_args.h_context != 0 {
            with_umd11(|st| {
                if let Some(dev) = st.devices.get_mut(&dev_id) {
                    dev.km_ctx = ctx_args.h_context;
                    dev.km_render = KmRenderBuffers {
                        cmd_buf: ctx_args.p_command_buffer as usize,
                        cmd_sz: ctx_args.command_buffer_size,
                        alloc_list: ctx_args.p_allocation_list as usize,
                        alloc_sz: ctx_args.allocation_list_size,
                        patch_list: ctx_args.p_patch_location_list as usize,
                        patch_sz: ctx_args.patch_location_list_size,
                    };
                }
            });
        } else {
            eprintln!(
                "[glassbone-d3d11] CreateDevice CreateContextCb -> 0x{ctx_hr:08x} h_ctx=0x{:x}",
                ctx_args.h_context
            );
        }
    }
    hr
}

unsafe extern "win64" fn adapter_close_adapter(hadapter: usize) -> i32 {
    let _g = SudGuard::enter();
    with_umd11(|st| {
        st.adapters.remove(&hadapter);
    });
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
        // 11_1 demands target-independent rasterization (ForcedSampleCount), which is not
        // implemented. Direct2D uses it for every shape as soon as 11_1 is claimed.
        130 | 1051 => {
            if !out.is_null() && sz >= 4 {
                unsafe { *(out as *mut u32) = 0x0000_0077 };
            }
            S_OK
        }
        // D3D11DDICAPS_SHADER (0x81 = 129): FL 11_0 requires bit 1 (0x02 = compute/raw/structured).
        // Do not advertise bit 0 (0x01 = D3D11DDICAPS_SHADER_DOUBLES) since doubles are unsupported.
        129 | 1052 => {
            if !out.is_null() && sz >= 4 {
                unsafe { *(out as *mut u32) = 0x0000_0002 };
            }
            S_OK
        }
        // D3D11_1DDICAPS_D3D11_OPTIONS (0x83 = 131):
        // D3D11_1DDI_D3D11_OPTIONS_DATA { BOOL OutputMergerLogicOp; BOOL AssignDebugBinarySupport; }.
        // OutputMergerLogicOp MUST be TRUE (1) whenever D3D_FEATURE_LEVEL_11_1 is advertised.
        131 => {
            if !out.is_null() && sz >= 4 {
                unsafe { *(out as *mut u32) = 1 };
            }
            S_OK
        }
        // D3D11DDICAPS_THREADING (128/1050), D3D11_1/WDDM 1.3 optional caps (zeroed S_OK).
        128 | 132 | 134 | 136 | 1050 | 1056 | 1057 => S_OK,
        // D3DWDDM1_3DDICAPS_MARKER (137): unsupported.
        137 => E_FAIL,
        _ => E_NOTIMPL,
    };
    if hr != S_OK || crate::runtime::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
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
    let h_rt_adapter = unsafe { *(p_open as *const usize) };
    let iface = unsafe { *(p_open.add(16) as *const u32) };
    let version = unsafe { *(p_open.add(20) as *const u32) };
    let funcs = unsafe { *(p_open.add(32) as *const *mut usize) };
    let adapter_id = alloc_id() as usize;
    with_umd11(|st| {
        st.adapters.insert(adapter_id, h_rt_adapter);
    });
    unsafe {
        *(p_open.add(8) as *mut usize) = adapter_id;
        if !funcs.is_null() {
            *funcs = adapter_calc_private_device_size as *const () as usize;
            *funcs.add(1) = adapter_create_device as *const () as usize;
            *funcs.add(2) = adapter_close_adapter as *const () as usize;
            *funcs.add(3) = adapter_get_supported_versions as *const () as usize;
            *funcs.add(4) = adapter_get_caps as *const () as usize;
        }
    }
    eprintln!(
        "[glassbone-d3d11] glassbone_umd64!OpenAdapter10_2(iface=0x{iface:08x}, ver=0x{version:08x}, rt_adp=0x{h_rt_adapter:x}) -> S_OK"
    );
    S_OK
}

/// Exported WDDM entry point: `glassbone_umd64.dll!OpenAdapter10`.
pub unsafe extern "win64" fn umd_open_adapter_10(p_open: *mut u8) -> i32 {
    let _g = SudGuard::enter();
    if p_open.is_null() {
        return E_INVALIDARG;
    }
    let h_rt_adapter = unsafe { *(p_open as *const usize) };
    let funcs = unsafe { *(p_open.add(32) as *const *mut usize) };
    let adapter_id = alloc_id() as usize;
    with_umd11(|st| {
        st.adapters.insert(adapter_id, h_rt_adapter);
    });
    unsafe {
        *(p_open.add(8) as *mut usize) = adapter_id;
        if !funcs.is_null() {
            *funcs = adapter_calc_private_device_size as *const () as usize;
            *funcs.add(1) = adapter_create_device as *const () as usize;
            *funcs.add(2) = adapter_close_adapter as *const () as usize;
        }
    }
    eprintln!("[glassbone-d3d11] glassbone_umd64!OpenAdapter10 -> S_OK");
    S_OK
}

#[cfg(test)]
mod presentation_tests {
    use super::*;
    use std::cell::RefCell;

    const ERROR: i32 = 0x887a_0005_u32 as i32;
    const PIXELS: [u32; 6] = [0xff11_2233, 2, 3, 4, 5, 0xff44_5566];

    #[derive(Debug, PartialEq, Eq)]
    enum Event {
        Create,
        Alloc([u32; 5]),
        Lock(u32, u32),
        Unlock(u32),
        Present(u32, u32, usize, usize),
        Free(u32),
        FreeResource(usize),
        Destroy(usize),
        Priority(u32, u32),
        Residency(u32),
        SetDisplayMode(u32),
    }

    #[derive(Default)]
    struct Trace {
        events: Vec<Event>,
        fail: &'static str,
        next: u32,
        rename: u32,
        data: [u8; 32],
        last_res_priv: Vec<u8>,
        last_alloc_priv: Vec<u8>,
        last_alloc_flags: u32,
        last_alloc_vidpn: u32,
    }

    unsafe fn trace<'a>(rt: usize) -> std::cell::RefMut<'a, Trace> {
        unsafe { &*(rt as *const RefCell<Trace>) }.borrow_mut()
    }

    unsafe extern "win64" fn create(rt: usize, args: *mut D3dddiCbCreateContext) -> i32 {
        let mut t = unsafe { trace(rt) };
        t.events.push(Event::Create);
        if t.fail == "create" {
            return ERROR;
        }
        if t.fail != "no-context" {
            unsafe {
                (*args).h_context = 77;
            }
        }
        S_OK
    }

    unsafe extern "win64" fn allocate(rt: usize, args: *mut D3dddiCbAllocate) -> i32 {
        let mut t = unsafe { trace(rt) };
        let args = unsafe { &mut *args };
        let info = unsafe { &mut *args.p_allocation_info };
        if info.private_driver_data_size != 20 && info.private_driver_data_size != 32 {
            return E_INVALIDARG;
        }
        let layout = unsafe { *info.p_private_driver_data.cast::<[u32; 5]>() };
        t.events.push(Event::Alloc(layout));
        t.last_alloc_flags = info.flags;
        t.last_alloc_vidpn = info.vid_pn_source_id;
        if !args.p_private_driver_data.is_null() && args.private_driver_data_size > 0 {
            let slice = unsafe {
                core::slice::from_raw_parts(
                    args.p_private_driver_data.cast::<u8>(),
                    args.private_driver_data_size as usize,
                )
            };
            t.last_res_priv = slice.to_vec();
        }
        if !info.p_private_driver_data.is_null() && info.private_driver_data_size > 0 {
            let slice = unsafe {
                core::slice::from_raw_parts(
                    info.p_private_driver_data.cast::<u8>(),
                    info.private_driver_data_size as usize,
                )
            };
            t.last_alloc_priv = slice.to_vec();
        }
        if t.fail == "allocate" || (t.fail == "destination" && t.next != 0) {
            return ERROR;
        }
        if t.fail == "primary-once" && (info.flags & D3DDDI_ALLOCATION_FLAG_PRIMARY) != 0 {
            return E_FAIL;
        }
        if t.fail != "no-allocation" {
            t.next += 1;
            info.h_allocation = t.next;
            if args.h_resource != 0 {
                args.h_km_resource = 0x100 + t.next;
            }
        }
        S_OK
    }

    unsafe extern "win64" fn lock(rt: usize, args: *mut D3dddiCbLock) -> i32 {
        let mut t = unsafe { trace(rt) };
        let args = unsafe { &mut *args };
        t.events.push(Event::Lock(args.h_allocation, args.flags));
        if t.fail == "lock" {
            return ERROR;
        }
        if t.rename != 0 {
            args.h_allocation = t.rename;
        }
        if t.fail == "no-handle" {
            args.h_allocation = 0;
        }
        if t.fail != "no-data" {
            args.p_data = unsafe { t.data.as_mut_ptr().add(1) };
        }
        S_OK
    }

    unsafe extern "win64" fn unlock(rt: usize, args: *const D3dddiCbUnlock) -> i32 {
        let mut t = unsafe { trace(rt) };
        t.events
            .push(Event::Unlock(unsafe { *(*args).ph_allocations }));
        if t.fail == "unlock" { ERROR } else { S_OK }
    }

    unsafe extern "win64" fn present(rt: usize, args: *mut DxgiDdiCbPresent) -> i32 {
        let mut t = unsafe { trace(rt) };
        let args = unsafe { &*args };
        t.events.push(Event::Present(
            args.h_src_allocation,
            args.h_dst_allocation,
            args.h_context,
            args.p_dxgi_context,
        ));
        if t.fail == "present" { ERROR } else { S_OK }
    }

    unsafe extern "win64" fn free(rt: usize, args: *const D3dddiCbDeallocate) -> i32 {
        let a = unsafe { &*args };
        if a.h_resource != 0 && a.num_allocations == 0 {
            unsafe { trace(rt) }
                .events
                .push(Event::FreeResource(a.h_resource));
        } else {
            unsafe { trace(rt) }
                .events
                .push(Event::Free(unsafe { *a.handle_list }));
        }
        S_OK
    }

    unsafe extern "win64" fn destroy(rt: usize, ctx: *const usize) -> i32 {
        unsafe { trace(rt) }
            .events
            .push(Event::Destroy(unsafe { *ctx }));
        S_OK
    }

    unsafe extern "win64" fn priority(rt: usize, args: *const KmAllocationList) -> i32 {
        let a = unsafe { &*args };
        unsafe { trace(rt) }
            .events
            .push(Event::Priority(unsafe { *a.handles }, unsafe { *a.values }));
        S_OK
    }

    unsafe extern "win64" fn residency(rt: usize, args: *const KmAllocationList) -> i32 {
        let a = unsafe { &*args };
        let mut t = unsafe { trace(rt) };
        for i in 0..a.count as usize {
            let handle = unsafe { *a.handles.add(i) };
            t.events.push(Event::Residency(handle));
            if t.fail == "residency" {
                return ERROR;
            }
            unsafe {
                *a.values.add(i) = handle;
            }
        }
        S_OK
    }

    unsafe extern "win64" fn set_display_mode(rt: usize, args: *mut D3dddiCbSetDisplayMode) -> i32 {
        let a = unsafe { &*args };
        let mut t = unsafe { trace(rt) };
        t.events.push(Event::SetDisplayMode(a.h_primary_allocation));
        if t.fail == "set-display-mode" {
            ERROR
        } else {
            S_OK
        }
    }

    fn texture(id: u32) -> D3d11Resource {
        D3d11Resource {
            dim: 3,
            format: 87,
            width: 3,
            height: 2,
            depth: 1,
            mip_levels: 1,
            array_size: 1,
            sample_count: 1,
            usage: 0,
            bind_flags: 0x20,
            misc_flags: 0,
            byte_stride: 0,
            subresources: vec![SubresourceData {
                width: 3,
                height: 2,
                depth: 1,
                row_pitch: 12,
                slice_pitch: 24,
                data: vec![id as u8; 24].into_boxed_slice(),
                dirty_cpu: true,
                dirty_km: false,
                gpu_written: false,
                km_alloc: 0,
            }],
            gl_buf: 0,
            own_view: None,
            view_copies: Vec::new(),
            gl_tex: 0,
            gl_target: GL_TEXTURE_2D,
            gpu_written: false,
            last_map_read_only: false,
            hrt_res: 0,
            km_resource: 0,
            km_pitch: 12,
            is_shared: false,
            opened_shared: false,
        }
    }

    fn device(t: &RefCell<Trace>) -> D3d11Device {
        let mut dev = D3d11Device::new();
        dev.callbacks = KmCallbacks {
            rt: ptr::from_ref(t) as usize,
            rt_adapter: 0,
            present: Some(present),
            kmt: KmDeviceCallbacks {
                create: Some(create),
                destroy: Some(destroy),
                allocate: Some(allocate),
                deallocate: Some(free),
                lock: Some(lock),
                unlock: Some(unlock),
                set_priority: Some(priority),
                residency: Some(residency),
                set_display_mode: Some(set_display_mode),
                ..Default::default()
            },
        };
        dev.resources.insert(1, texture(1));
        dev.resources.insert(2, texture(2));
        dev
    }

    fn detach(dev: &mut D3d11Device, destination: bool) -> KmPresentPlan {
        let src = PresentSurface::describe(dev, 1, 0).unwrap();
        let dst = destination.then(|| PresentSurface::describe(dev, 2, 0).unwrap());
        KmPresentPlan::detach(dev, src, dst)
    }

    #[test]
    fn x64_callback_and_dxgi_argument_layouts() {
        use core::mem::{offset_of, size_of};
        assert_eq!(offset_of!(DxgiBltArgs, src), 40);
        assert_eq!(offset_of!(DxgiBltArgs, src_index), 48);
        assert_eq!(offset_of!(DxgiPresentArgs, dst), 24);
        assert_eq!(offset_of!(DxgiPresentArgs, dxgi_context), 40);
        assert_eq!(offset_of!(DxgiDdiCbPresent, h_context), 16);
        assert_eq!(offset_of!(D3dddiCbCreateContext, h_context), 32);
        assert_eq!(offset_of!(D3dddiCbAllocate, p_allocation_info), 32);
        assert_eq!(offset_of!(D3dddiCbLock, p_data), 24);
        assert_eq!(offset_of!(KmDeviceCallbacks, set_display_mode), 4 * 8);
        assert_eq!(offset_of!(KmDeviceCallbacks, render), 6 * 8);
        assert_eq!(offset_of!(KmDeviceCallbacks, lock), 7 * 8);
        assert_eq!(offset_of!(KmDeviceCallbacks, create), 14 * 8);
        assert_eq!(size_of::<KmDeviceCallbacks>(), 16 * 8);
        assert_eq!(size_of::<D3dddiAllocationList>(), 8);
        assert_eq!(size_of::<D3dddiPatchLocationList>(), 24);
        assert_eq!(offset_of!(D3dddiCbRender, p_new_command_buffer), 0x10);
        assert_eq!(offset_of!(D3dddiCbRender, flags), 0x3c);
        assert_eq!(offset_of!(D3dddiCbRender, h_context), 0x40);
        assert_eq!(offset_of!(D3dddiCbRender, broadcast_context), 0x50);
        assert_eq!(offset_of!(D3dddiCbRender, queued_buffer_count), 0x250);
        assert_eq!(offset_of!(D3dddiCbRender, p_private_driver_data), 0x260);
        assert_eq!(size_of::<D3dddiCbSetDisplayMode>(), 8);
        assert_eq!(size_of::<DxgiSetDisplayModeArgs>(), 24);
        assert_eq!(offset_of!(DxgiResidencyArgs, count), 24);
        assert_eq!(size_of::<DxgiResidencyArgs>(), 32);
        assert_eq!(
            offset_of!(D3dddiOpenAllocationInfo, p_private_driver_data),
            8
        );
        assert_eq!(
            offset_of!(D3dddiOpenAllocationInfo, private_driver_data_size),
            16
        );
        assert_eq!(size_of::<D3dddiOpenAllocationInfo>(), 24);
        assert_eq!(
            offset_of!(D3d10DdiArgOpenResource, p_open_allocation_info),
            8
        );
        assert_eq!(offset_of!(D3d10DdiArgOpenResource, h_km_resource), 16);
        assert_eq!(
            offset_of!(D3d10DdiArgOpenResource, p_private_driver_data),
            24
        );
        assert_eq!(
            offset_of!(D3d10DdiArgOpenResource, private_driver_data_size),
            32
        );
        assert_eq!(size_of::<D3d10DdiArgOpenResource>(), 40);
        assert_eq!(offset_of!(DxgiResolveSharedArgs, resource), 8);
        assert_eq!(size_of::<DxgiResolveSharedArgs>(), 16);
        assert_eq!(size_of::<SharedResourceDesc>(), 64);
    }

    #[test]
    fn shared_resource_create_open_resolve_and_destroy_roundtrip() {
        let t = RefCell::new(Trace::default());
        let dev = device(&t);
        let mut dev_id = register(dev);
        let dev_ptr = ptr::from_mut(&mut dev_id).cast::<c_void>();

        let mip_info: [u32; 6] = [3, 2, 1, 3, 2, 1];
        let init_bytes: Vec<u8> = PIXELS.iter().flat_map(|p| p.to_le_bytes()).collect();
        let mut init_up = [0u8; 16];
        unsafe {
            *(init_up.as_mut_ptr() as *mut *const u8) = init_bytes.as_ptr();
            *(init_up.as_mut_ptr().add(8) as *mut u32) = 12;
            *(init_up.as_mut_ptr().add(12) as *mut u32) = 24;
        }
        let mut create_args = [0u8; 72];
        unsafe {
            *(create_args.as_mut_ptr() as *mut *const u32) = mip_info.as_ptr();
            *(create_args.as_mut_ptr().add(8) as *mut *const u8) = init_up.as_ptr();
            *(create_args.as_mut_ptr().add(16) as *mut u32) = 3; // Texture2D
            *(create_args.as_mut_ptr().add(20) as *mut u32) = 0; // Default usage
            *(create_args.as_mut_ptr().add(24) as *mut u32) = 0x28; // SRV | RTV
            *(create_args.as_mut_ptr().add(32) as *mut u32) = D3D10_DDI_RESOURCE_MISC_SHARED;
            *(create_args.as_mut_ptr().add(36) as *mut u32) = 87; // B8G8R8A8_UNORM
            *(create_args.as_mut_ptr().add(40) as *mut u32) = 1; // SampleCount
            *(create_args.as_mut_ptr().add(48) as *mut u32) = 1; // MipLevels
            *(create_args.as_mut_ptr().add(52) as *mut u32) = 1; // ArraySize
        }

        let mut created_handle: u64 = 0;
        let hrt_created = 0xdead_0001usize as *mut c_void;
        unsafe {
            ddi_create_resource(
                dev_ptr,
                create_args.as_ptr(),
                ptr::from_mut(&mut created_handle).cast(),
                hrt_created,
            );
        }
        assert_ne!(created_handle, 0);
        assert_eq!(&t.borrow().data[1..25], init_bytes.as_slice());

        // Open the same shared resource via GBSR private driver data.
        let res_priv = t.borrow().last_res_priv.clone();
        let alloc_priv = t.borrow().last_alloc_priv.clone();
        assert_eq!(res_priv.len(), core::mem::size_of::<SharedResourceDesc>());
        assert_eq!(alloc_priv.len(), 32);

        let open_alloc = D3dddiOpenAllocationInfo {
            h_allocation: 1,
            _pad0: 0,
            p_private_driver_data: alloc_priv.as_ptr().cast(),
            private_driver_data_size: alloc_priv.len() as u32,
            _pad1: 0,
        };
        let open_args = D3d10DdiArgOpenResource {
            num_allocations: 1,
            _pad0: 0,
            p_open_allocation_info: &open_alloc,
            h_km_resource: 0x101,
            _pad1: 0,
            p_private_driver_data: res_priv.as_ptr().cast(),
            private_driver_data_size: res_priv.len() as u32,
            _pad2: 0,
        };
        let mut opened_handle: u64 = 0;
        let hrt_opened = 0xdead_0002usize as *mut c_void;
        unsafe {
            ddi_open_resource(
                dev_ptr,
                &open_args,
                ptr::from_mut(&mut opened_handle).cast(),
                hrt_opened,
            );
        }
        assert_ne!(opened_handle, 0);
        with_umd11(|st| {
            let res = &st.devices[&dev_id].resources[&opened_handle];
            assert_eq!((res.width, res.height, res.format), (3, 2, 87));
            assert!(res.is_shared && res.opened_shared);
            assert_eq!(res.subresources[0].data.as_ref(), init_bytes.as_slice());
        });

        // Update producer CPU pixels, resolve shared resource, and verify KM data updated.
        let updated = [0x5au8; 24];
        with_umd11(|st| {
            let res = st
                .devices
                .get_mut(&dev_id)
                .unwrap()
                .resources
                .get_mut(&created_handle)
                .unwrap();
            res.subresources[0].data.copy_from_slice(&updated);
            res.subresources[0].dirty_km = true;
        });
        let resolve = DxgiResolveSharedArgs {
            device: dev_ptr,
            resource: ptr::from_ref(&created_handle).cast(),
        };
        assert_eq!(unsafe { dxgi_ddi_resolve_shared_resource(&resolve) }, S_OK);
        assert_eq!(&t.borrow().data[1..25], &updated);

        // A present hands over the surfaces that it names and leaves the others alone.
        let latest = [0x77u8; 24];
        with_umd11(|st| {
            let resources = &mut st.devices.get_mut(&dev_id).unwrap().resources;
            let sr = &mut resources.get_mut(&created_handle).unwrap().subresources[0];
            sr.data.copy_from_slice(&latest);
            sr.dirty_km = true;
        });
        for (only, expected) in [(opened_handle, updated), (created_handle, latest)] {
            drop(unsafe { hand_over_shared(SudGuard::enter(), dev_ptr, Some(&[only])) });
            assert_eq!(&t.borrow().data[1..25], &expected);
        }

        // Destroy both shared handles and confirm DeallocateCb receives hResource.
        unsafe {
            ddi_destroy_resource(dev_ptr, ptr::from_mut(&mut opened_handle).cast());
            ddi_destroy_resource(dev_ptr, ptr::from_mut(&mut created_handle).cast());
            ddi_destroy_device(dev_ptr);
        }
        let events = &t.borrow().events;
        assert!(events.contains(&Event::FreeResource(hrt_opened as usize)));
        assert!(events.contains(&Event::FreeResource(hrt_created as usize)));
    }

    #[test]
    fn open_resource_decodes_gdi_gbal_redirection_surface() {
        let mut t = Trace::default();
        let expected: Vec<u8> = PIXELS.iter().flat_map(|p| p.to_le_bytes()).collect();
        t.data[1..25].copy_from_slice(&expected);
        let t = RefCell::new(t);
        let dev = device(&t);
        let mut dev_id = register(dev);
        let dev_ptr = ptr::from_mut(&mut dev_id).cast::<c_void>();

        // Simulate a GDI/DWM standard allocation from nt_wddm.c (GBAL only, no GBSR).
        let gbal: [u32; 8] = [GB_WDDM_ALLOC_MAGIC, 24, 3, 2, 12, 22, 0, 1]; // X8R8G8B8
        let open_alloc = D3dddiOpenAllocationInfo {
            h_allocation: 7,
            _pad0: 0,
            p_private_driver_data: gbal.as_ptr().cast(),
            private_driver_data_size: core::mem::size_of_val(&gbal) as u32,
            _pad1: 0,
        };
        let open_args = D3d10DdiArgOpenResource {
            num_allocations: 1,
            _pad0: 0,
            p_open_allocation_info: &open_alloc,
            h_km_resource: 0x207,
            _pad1: 0,
            p_private_driver_data: ptr::null(),
            private_driver_data_size: 0,
            _pad2: 0,
        };
        let mut opened_handle: u64 = 0;
        let hrt_gdi = 0xbeef_0007usize as *mut c_void;
        unsafe {
            ddi_open_resource(
                dev_ptr,
                &open_args,
                ptr::from_mut(&mut opened_handle).cast(),
                hrt_gdi,
            );
        }
        assert_ne!(opened_handle, 0);
        with_umd11(|st| {
            let res = &st.devices[&dev_id].resources[&opened_handle];
            assert_eq!((res.dim, res.width, res.height, res.format), (3, 3, 2, 88));
            assert_eq!(res.subresources[0].km_alloc, 7);
            assert_eq!(res.subresources[0].data.as_ref(), expected.as_slice());
        });
        unsafe { ddi_destroy_device(dev_ptr) };
        assert!(
            t.borrow()
                .events
                .contains(&Event::FreeResource(hrt_gdi as usize))
        );
    }

    #[test]
    fn exact_bgra_rows_explicit_destination_and_renamed_handle_are_reused() {
        use Event::*;
        let t = RefCell::new(Trace {
            data: [0xaa; 32],
            rename: 9,
            ..Default::default()
        });
        let mut dev = device(&t);
        for frame in 1..=2 {
            let mut plan = detach(&mut dev, true);
            assert!(dev.presenting);
            assert_eq!(unsafe { plan.submit(123, &PIXELS) }, Ok(()));
            plan.finish(&mut dev, S_OK);
            unsafe { plan.release() };
            assert!(!dev.presenting);
            assert_eq!(dev.present_frames, frame);
            assert_eq!(dev.resources[&1].subresources[0].km_alloc, 9);
            assert_eq!(dev.resources[&2].subresources[0].km_alloc, 2);
        }
        let layout = [0x4742_414c, 24, 3, 2, 12];
        let t = t.borrow();
        assert_eq!(t.data[0], 0xaa);
        assert_eq!(
            &t.data[1..25],
            PIXELS
                .iter()
                .flat_map(|p| p.to_le_bytes())
                .collect::<Vec<_>>()
        );
        assert_eq!(&t.data[25..], &[0xaa; 7]);
        assert_eq!(
            t.events,
            [
                Create,
                Alloc(layout),
                Alloc(layout),
                Lock(1, 0x12),
                Unlock(9),
                Present(9, 2, 77, 123),
                Lock(9, 0x12),
                Unlock(9),
                Present(9, 2, 77, 123),
            ]
        );
    }

    #[test]
    fn shared_buffers_are_written_in_their_own_format_and_never_beyond_it() {
        // A 3x2 A8 swap chain buffer: 6 bytes. As BGRA the frame would be 24.
        let t = RefCell::new(Trace {
            data: [0xaa; 32],
            ..Default::default()
        });
        let mut dev = device(&t);
        let res = dev.resources.get_mut(&1).unwrap();
        res.format = 65;
        res.km_pitch = 3;
        res.hrt_res = 0x10;
        res.km_resource = 0x20;
        res.subresources[0].row_pitch = 3;
        res.subresources[0].km_alloc = 5;
        let mut plan = detach(&mut dev, false);
        let frame = [0x0403_0201_u32, 0xffff_0605];
        assert_eq!(unsafe { plan.submit(123, &PIXELS) }, Err(E_INVALIDARG));
        assert_eq!(unsafe { plan.submit(123, &frame) }, Ok(()));
        plan.finish(&mut dev, S_OK);
        unsafe { plan.release() };
        assert_eq!(&t.borrow().data[1..7], &[1, 2, 3, 4, 5, 6]);
        assert_eq!(&t.borrow().data[7..], &[0xaa; 25]);

        // Rows of a buffer with padding keep its pitch.
        t.borrow_mut().data = [0xaa; 32];
        dev.resources.get_mut(&1).unwrap().km_pitch = 4;
        let mut plan = detach(&mut dev, false);
        assert_eq!(unsafe { plan.submit(123, &frame) }, Ok(()));
        plan.finish(&mut dev, S_OK);
        unsafe { plan.release() };
        assert_eq!(&t.borrow().data[1..9], &[1, 2, 3, 0xaa, 4, 5, 6, 0xaa]);
    }

    #[test]
    fn invalid_frames_and_missing_callbacks_do_not_enter_the_runtime() {
        let t = RefCell::new(Trace::default());
        let mut dev = device(&t);
        assert_eq!(frame_bytes(0, 2), None);
        assert_eq!(frame_bytes(3, 0), None);
        assert_eq!(frame_bytes(16384, 16384), Some(1 << 30));
        assert_eq!(frame_bytes(16385, 1), None);
        assert_eq!(frame_bytes(u32::MAX, u32::MAX), None);
        assert!(matches!(
            PresentSurface::describe(&dev, 1, 1),
            Err(E_INVALIDARG)
        ));
        let mut plan = detach(&mut dev, false);
        assert_eq!(unsafe { plan.submit(0, &PIXELS) }, Err(E_INVALIDARG));
        assert_eq!(unsafe { plan.submit(1, &PIXELS[..5]) }, Err(E_INVALIDARG));
        plan.cb.kmt.destroy = None;
        assert_eq!(unsafe { plan.submit(1, &PIXELS) }, Err(E_NOTIMPL));
        assert!(t.borrow().events.is_empty());
    }

    #[test]
    fn failures_keep_the_original_hresult_and_do_not_advance_the_frame_counter() {
        use Event::*;
        for (fail, expected, num_unlocks, num_presents) in [
            ("create", ERROR, 0, 0),
            ("no-context", E_FAIL, 0, 0),
            ("allocate", ERROR, 0, 0),
            ("no-allocation", E_FAIL, 0, 0),
            ("destination", ERROR, 0, 0),
            ("lock", ERROR, 0, 0),
            ("no-data", E_FAIL, 1, 0),
            ("no-handle", E_FAIL, 1, 0),
            ("unlock", ERROR, 1, 0),
            ("present", ERROR, 1, 1),
        ] {
            let t = RefCell::new(Trace {
                fail,
                ..Default::default()
            });
            let mut dev = device(&t);
            let mut plan = detach(&mut dev, true);
            let hr = unsafe { plan.submit(123, &PIXELS) }.unwrap_err();
            assert_eq!(hr, expected, "{fail}");
            plan.finish(&mut dev, hr);
            unsafe { plan.release() };
            assert_eq!(dev.present_frames, 0, "{fail}");
            assert!(!dev.presenting);
            let t = t.borrow();
            assert_eq!(
                t.events.iter().filter(|e| matches!(e, Unlock(_))).count(),
                num_unlocks,
                "{fail}"
            );
            assert_eq!(
                t.events.iter().filter(|e| matches!(e, Present(..))).count(),
                num_presents,
                "{fail}"
            );
            if fail == "unlock" {
                assert_eq!(dev.resources[&1].subresources[0].km_alloc, 0);
                assert_eq!(t.events.last(), Some(&Free(1)));
            }
        }
    }

    #[test]
    fn detached_handles_are_reclaimed_once_if_resource_or_device_disappears() {
        use Event::*;
        let t = RefCell::new(Trace::default());
        let mut dev = device(&t);
        let mut plan = detach(&mut dev, true);
        unsafe {
            plan.submit(101, &PIXELS).unwrap();
        }
        dev.resources.remove(&1);
        plan.finish(&mut dev, S_OK);
        unsafe {
            plan.release();
            plan.release();
        }
        assert_eq!(t.borrow().events.last(), Some(&Free(1)));
        dev.resources.insert(1, texture(3));
        let mut plan = detach(&mut dev, true);
        unsafe {
            plan.submit(102, &PIXELS).unwrap();
        }
        drop(dev);
        unsafe {
            plan.release();
            plan.release();
        }
        let t = t.borrow();
        assert!(
            t.events
                .ends_with(&[Present(3, 2, 77, 102), Free(3), Free(2), Destroy(77)])
        );
        assert_eq!(t.events.iter().filter(|e| matches!(e, Free(_))).count(), 3);
    }

    fn register(dev: D3d11Device) -> u64 {
        let id = alloc_id();
        with_umd11(|st| {
            st.devices.insert(id, dev);
        });
        id
    }

    #[test]
    fn rotation_moves_cpu_and_kernel_storage_together_and_bad_lists_are_atomic() {
        let t = RefCell::new(Trace::default());
        let mut dev = device(&t);
        dev.resources.insert(3, texture(3));
        for (id, res) in &mut dev.resources {
            res.subresources[0].km_alloc = *id as u32;
            res.subresources[0].dirty_cpu = *id != 2;
        }
        let mut id = register(dev);
        let handles = [1_u64, 2, 3, 0];
        let [a, b, c, invalid] = handles
            .each_ref()
            .map(|h| ptr::from_ref(h).cast::<c_void>());
        let rotate = |list: &[*const c_void]| unsafe {
            dxgi_ddi_rotate_resource_identities(&DxgiRotateArgs {
                device: ptr::from_ref(&id).cast(),
                resources: list.as_ptr(),
                count: list.len() as u32,
            })
        };
        assert_eq!(rotate(&[a, b, invalid]), E_INVALIDARG);
        assert_eq!(rotate(&[a, b, a]), E_INVALIDARG);
        assert_eq!(rotate(&[a, b, c]), S_OK);
        with_umd11(|st| {
            let dev = &st.devices[&id];
            for (key, new_id) in [(1, 2), (2, 3), (3, 1)] {
                let sr = &dev.resources[&key].subresources[0];
                assert_eq!(sr.km_alloc, new_id);
                assert_eq!(sr.data[0], new_id as u8);
                assert_eq!(sr.dirty_cpu, new_id != 2);
            }
        });
        unsafe { ddi_destroy_device(ptr::from_mut(&mut id).cast()) };
        assert_eq!(
            t.borrow()
                .events
                .iter()
                .filter(|e| matches!(e, Event::Free(_)))
                .count(),
            3
        );
    }

    #[test]
    fn rotation_preserves_hrt_and_km_resource_pairing() {
        let t = RefCell::new(Trace::default());
        let mut dev = device(&t);
        dev.resources.insert(3, texture(3));
        for (id, res) in &mut dev.resources {
            res.hrt_res = 0x100 + *id as usize;
            res.km_resource = 0x200 + *id as u32;
            res.subresources[0].km_alloc = *id as u32;
        }
        let mut id = register(dev);
        let handles = [1_u64, 2, 3];
        let [a, b, c] = handles
            .each_ref()
            .map(|h| ptr::from_ref(h).cast::<c_void>());
        let rc = unsafe {
            dxgi_ddi_rotate_resource_identities(&DxgiRotateArgs {
                device: ptr::from_ref(&id).cast(),
                resources: [a, b, c].as_ptr(),
                count: 3,
            })
        };
        assert_eq!(rc, S_OK);
        with_umd11(|st| {
            let dev = &st.devices[&id];
            for (key, backing_id) in [(1_u64, 2_u32), (2, 3), (3, 1)] {
                let res = &dev.resources[&key];
                assert_eq!(res.hrt_res, 0x100 + key as usize);
                assert_eq!(res.km_resource, 0x200 + key as u32);
                assert_eq!(res.subresources[0].km_alloc, backing_id);
                assert_eq!(res.subresources[0].data[0], backing_id as u8);
            }
        });
        unsafe { ddi_destroy_device(ptr::from_mut(&mut id).cast()) };
        assert_eq!(
            t.borrow()
                .events
                .iter()
                .filter(|e| matches!(e, Event::FreeResource(_)))
                .count(),
            3
        );
    }

    #[test]
    fn residency_and_priority_use_the_allocations_and_propagate_failures() {
        let t = RefCell::new(Trace::default());
        let mut dev = device(&t);
        dev.resources.get_mut(&1).unwrap().subresources[0].km_alloc = 2;
        dev.resources.get_mut(&2).unwrap().subresources[0].km_alloc = 3;
        let mut id = register(dev);
        let handles = [1_u64, 2];
        let resources = handles
            .each_ref()
            .map(|h| ptr::from_ref(h).cast::<c_void>());
        let mut status = [0_u32; 2];
        let mut query = DxgiResidencyArgs {
            device: ptr::from_ref(&id).cast(),
            resources: resources.as_ptr(),
            status: status.as_mut_ptr(),
            count: 1,
        };
        assert_eq!(
            unsafe { dxgi_ddi_query_resource_residency(&query) },
            0x0876_0876
        );
        query.count = 2;
        assert_eq!(
            unsafe { dxgi_ddi_query_resource_residency(&query) },
            0x0876_0875
        );
        assert_eq!(status, [2, 3]);
        t.borrow_mut().fail = "residency";
        assert_eq!(unsafe { dxgi_ddi_query_resource_residency(&query) }, ERROR);
        let priority = DxgiPriorityArgs {
            device: query.device,
            resource: resources[0],
            priority: 0x7fff_ffff,
        };
        assert_eq!(unsafe { dxgi_ddi_set_resource_priority(&priority) }, S_OK);
        assert_eq!(
            t.borrow().events.last(),
            Some(&Event::Priority(2, 0x7fff_ffff))
        );
        unsafe { ddi_destroy_device(ptr::from_mut(&mut id).cast()) };
    }

    #[test]
    fn blit_selects_a_filter_and_rejects_invalid_or_unimplemented_transforms() {
        let t = RefCell::new(Trace::default());
        let dev = device(&t);
        let src = PresentSurface::describe(&dev, 1, 0).unwrap();
        let dst = PresentSurface::describe(&dev, 2, 0).unwrap();
        let mut args = DxgiBltArgs {
            device: ptr::null(),
            src: ptr::null(),
            dst: ptr::null(),
            src_index: 0,
            dst_index: 0,
            left: 0,
            top: 0,
            right: 3,
            bottom: 2,
            flags: 8,
            rotate: 1,
        };
        assert_eq!(args.filter(&src, &dst, 1), Ok(GL_NEAREST as u32));
        args.left = 1;
        assert_eq!(args.filter(&src, &dst, 1), Ok(GL_LINEAR as u32));
        assert_eq!(args.filter(&src, &dst, 4), Err(E_NOTIMPL));
        args.rotate = 2;
        assert_eq!(args.filter(&src, &dst, 1), Err(E_NOTIMPL));
        args.bottom = 3;
        assert_eq!(args.filter(&src, &dst, 1), Err(E_INVALIDARG));
    }

    #[test]
    fn fill_dxgi_base_funcs_respects_d3d10_0_vs_dxgi1_1_table_size() {
        const SENTINEL: usize = 0xDEAD_BEEF_CAFE_BABE;
        let mut table10 = [SENTINEL; 9];
        fill_dxgi_base_funcs(table10.as_mut_ptr(), 0x000A_0000);
        assert!(table10[..7].iter().all(|&p| p != SENTINEL && p != 0));
        assert_eq!(table10[7], SENTINEL);
        assert_eq!(table10[8], SENTINEL);

        let mut table11 = [SENTINEL; 9];
        fill_dxgi_base_funcs(table11.as_mut_ptr(), 0x000B_000A);
        assert!(table11[..8].iter().all(|&p| p != SENTINEL && p != 0));
        assert_eq!(
            table11[7],
            dxgi_ddi_resolve_shared_resource as *const () as usize
        );
        assert_eq!(table11[8], SENTINEL);
    }

    #[test]
    fn shared_resource_misc_mask_includes_keyedmutex_and_nthandle() {
        assert_ne!(
            SHARED_RESOURCE_MISC_MASK & D3D10_DDI_RESOURCE_MISC_SHARED,
            0
        );
        assert_ne!(
            SHARED_RESOURCE_MISC_MASK & D3D11_DDI_RESOURCE_MISC_SHARED_KEYEDMUTEX,
            0
        );
        assert_ne!(
            SHARED_RESOURCE_MISC_MASK & D3D11_DDI_RESOURCE_MISC_SHARED_NTHANDLE,
            0
        );
    }

    #[test]
    fn primary_desc_handles_optional_opt_out_and_mandatory_primary_set_display_mode() {
        let t = RefCell::new(Trace::default());
        let dev = device(&t);
        let mut dev_id = register(dev);
        let dev_ptr = ptr::from_mut(&mut dev_id).cast::<c_void>();

        let mip_info: [u32; 6] = [3, 2, 1, 3, 2, 1];
        // 1a. Optional primary succeeding: no NO_SCANOUT, PRIMARY flag passed, km_alloc != 0.
        let mut opt_primary_ok = [0u8; 48];
        unsafe {
            *(opt_primary_ok.as_mut_ptr() as *mut u32) = DXGI_DDI_PRIMARY_OPTIONAL;
            *(opt_primary_ok.as_mut_ptr().add(4) as *mut u32) = 2;
        }
        let mut create_opt_ok = [0u8; 72];
        unsafe {
            *(create_opt_ok.as_mut_ptr() as *mut *const u32) = mip_info.as_ptr();
            *(create_opt_ok.as_mut_ptr().add(16) as *mut u32) = 3; // Texture2D
            *(create_opt_ok.as_mut_ptr().add(24) as *mut u32) = 0x120; // RTV | PRESENT
            *(create_opt_ok.as_mut_ptr().add(36) as *mut u32) = 87; // B8G8R8A8_UNORM
            *(create_opt_ok.as_mut_ptr().add(40) as *mut u32) = 1;
            *(create_opt_ok.as_mut_ptr().add(48) as *mut u32) = 1;
            *(create_opt_ok.as_mut_ptr().add(52) as *mut u32) = 1;
            *(create_opt_ok.as_mut_ptr().add(56) as *mut *mut u8) = opt_primary_ok.as_mut_ptr();
        }
        let mut opt_ok_handle: u64 = 0;
        let hrt_opt_ok = 0xdead_0010usize as *mut c_void;
        unsafe {
            ddi_create_resource(
                dev_ptr,
                create_opt_ok.as_ptr(),
                ptr::from_mut(&mut opt_ok_handle).cast(),
                hrt_opt_ok,
            );
        }
        assert_ne!(opt_ok_handle, 0);
        let drv_flags_ok = unsafe { *(opt_primary_ok.as_ptr().add(40) as *const u32) };
        assert_eq!(drv_flags_ok, 0);
        assert_eq!(t.borrow().last_alloc_flags, D3DDDI_ALLOCATION_FLAG_PRIMARY);
        assert_eq!(t.borrow().last_alloc_vidpn, 2);
        with_umd11(|st| {
            let sr = &st.devices[&dev_id].resources[&opt_ok_handle].subresources[0];
            assert_ne!(sr.km_alloc, 0);
        });

        // 1b. Optional primary when primary AllocateCb fails: sets NO_SCANOUT and retries
        //     once as a non-primary KM allocation so km_alloc is still non-zero.
        let mut opt_primary_fb = [0u8; 48];
        unsafe {
            *(opt_primary_fb.as_mut_ptr() as *mut u32) = DXGI_DDI_PRIMARY_OPTIONAL;
            *(opt_primary_fb.as_mut_ptr().add(4) as *mut u32) = 2;
        }
        let mut create_opt_fb = create_opt_ok;
        unsafe {
            *(create_opt_fb.as_mut_ptr().add(56) as *mut *mut u8) = opt_primary_fb.as_mut_ptr();
        }
        t.borrow_mut().fail = "primary-once";
        let events_before_fb = t.borrow().events.len();
        let mut opt_fb_handle: u64 = 0;
        let hrt_opt_fb = 0xdead_0012usize as *mut c_void;
        unsafe {
            ddi_create_resource(
                dev_ptr,
                create_opt_fb.as_ptr(),
                ptr::from_mut(&mut opt_fb_handle).cast(),
                hrt_opt_fb,
            );
        }
        t.borrow_mut().fail = "";
        assert_ne!(opt_fb_handle, 0);
        let drv_flags_fb = unsafe { *(opt_primary_fb.as_ptr().add(40) as *const u32) };
        assert_eq!(drv_flags_fb, DXGI_DDI_PRIMARY_DRIVER_FLAG_NO_SCANOUT);
        assert_eq!(t.borrow().events.len(), events_before_fb + 2);
        assert_eq!(t.borrow().last_alloc_flags, 0);
        assert_eq!(t.borrow().last_alloc_vidpn, 0);
        with_umd11(|st| {
            let sr = &st.devices[&dev_id].resources[&opt_fb_handle].subresources[0];
            assert_ne!(sr.km_alloc, 0);
        });

        // 2. Non-optional primary: allocates KM primary with Primary flag + VidPnSourceId
        //    and forwards SetDisplayMode to pfnSetDisplayModeCb.
        let mut mand_primary = [0u8; 48];
        unsafe {
            *(mand_primary.as_mut_ptr() as *mut u32) = 0;
            *(mand_primary.as_mut_ptr().add(4) as *mut u32) = 3; // VidPnSourceId
        }
        let mut create_mand = create_opt_ok;
        unsafe {
            *(create_mand.as_mut_ptr().add(56) as *mut *mut u8) = mand_primary.as_mut_ptr();
        }
        let mut mand_handle: u64 = 0;
        let hrt_mand = 0xdead_0011usize as *mut c_void;
        unsafe {
            ddi_create_resource(
                dev_ptr,
                create_mand.as_ptr(),
                ptr::from_mut(&mut mand_handle).cast(),
                hrt_mand,
            );
        }
        assert_ne!(mand_handle, 0);
        assert_eq!(t.borrow().last_alloc_flags, D3DDDI_ALLOCATION_FLAG_PRIMARY);
        assert_eq!(t.borrow().last_alloc_vidpn, 3);
        let mand_mode = DxgiSetDisplayModeArgs {
            device: dev_ptr,
            resource: ptr::from_ref(&mand_handle).cast(),
            subresource: 0,
        };
        assert_eq!(unsafe { dxgi_ddi_set_display_mode(&mand_mode) }, S_OK);
        assert!(
            t.borrow()
                .events
                .iter()
                .any(|e| matches!(e, Event::SetDisplayMode(_)))
        );
        unsafe {
            ddi_destroy_resource(dev_ptr, ptr::from_mut(&mut mand_handle).cast());
            ddi_destroy_resource(dev_ptr, ptr::from_mut(&mut opt_fb_handle).cast());
            ddi_destroy_resource(dev_ptr, ptr::from_mut(&mut opt_ok_handle).cast());
            ddi_destroy_device(dev_ptr);
        }
    }

    #[test]
    #[ignore = "requires a Mesa EGL OpenGL 4.3 context"]
    fn mesa_dxgi_blt_and_readback_keep_bgra_rows_and_destination_bounds() {
        let t = RefCell::new(Trace::default());
        let mut dev = device(&t);
        let src = dev.resources.get_mut(&1).unwrap();
        for (bytes, pixel) in src.subresources[0]
            .data
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .zip(PIXELS)
        {
            bytes.copy_from_slice(&pixel.to_le_bytes());
        }
        let dst = dev.resources.get_mut(&2).unwrap();
        dst.width = 5;
        dst.height = 4;
        let sr = &mut dst.subresources[0];
        sr.width = 5;
        sr.height = 4;
        sr.row_pitch = 20;
        sr.slice_pitch = 80;
        sr.data = vec![0xad; 80].into_boxed_slice();
        let mut id = register(dev);
        let source = 1_u64;
        let target = 2_u64;
        let args = DxgiBltArgs {
            device: ptr::from_ref(&id).cast(),
            dst: ptr::from_ref(&target).cast(),
            src: ptr::from_ref(&source).cast(),
            src_index: 0,
            dst_index: 0,
            left: 1,
            top: 1,
            right: 4,
            bottom: 3,
            flags: 8,
            rotate: 1,
        };
        assert_eq!(unsafe { dxgi_ddi_blt(&args) }, S_OK);
        let mut pixels = Vec::new();
        with_umd11(|st| {
            ensure_gl(st).expect("Mesa EGL context");
            let gl = st.gl.as_ref().unwrap();
            let dev = st.devices.get_mut(&id).unwrap();
            let dst = PresentSurface::describe(dev, target, 0).unwrap();
            dst.readback(gl, dev.resources.get_mut(&target).unwrap(), &mut pixels)
                .unwrap();
        });
        unsafe { ddi_destroy_device(ptr::from_mut(&mut id).cast()) };
        let mut expected = [0xadad_adad; 20];
        expected[6..9].copy_from_slice(&PIXELS[..3]);
        expected[11..14].copy_from_slice(&PIXELS[3..]);
        assert_eq!(pixels, expected);
    }

    #[test]
    fn d3d11_1_and_wddm1_3_abi_layouts_and_vtable_slots() {
        assert_eq!(core::mem::size_of::<DxgiBlt1Args>(), 80);
        assert_eq!(core::mem::size_of::<DxgiPresent1Args>(), 80);
        assert_eq!(core::mem::size_of::<D3dddiCbEscape>(), 40);
        assert_eq!(core::mem::size_of::<GbWddmEscapeRead>(), 24);

        let mut dev_11_1 = [0usize; 155];
        fill_d3d11_device_funcs(dev_11_1.as_mut_ptr(), 0x000B_000F);
        assert!(dev_11_1.iter().all(|&f| f != 0));
        assert_eq!(dev_11_1[48], ddi_flush_11_1 as *const () as usize);
        assert_eq!(
            dev_11_1[74],
            ddi_create_blend_state_11_1 as *const () as usize
        );
        assert_eq!(
            dev_11_1[83],
            ddi_create_vertex_shader_11_1 as *const () as usize
        );
        assert_eq!(
            dev_11_1[85],
            ddi_create_pixel_shader_11_1 as *const () as usize
        );
        assert_eq!(
            dev_11_1[153],
            ddi_check_direct_flip_support as *const () as usize
        );
        assert_eq!(dev_11_1[154], ddi_clear_view as *const () as usize);

        let mut dev_1_3 = [0usize; 164];
        fill_d3d11_device_funcs(dev_1_3.as_mut_ptr(), 0x000B_0010);
        assert!(dev_1_3.iter().all(|&f| f != 0));
        assert_eq!(
            dev_1_3[96],
            ddi_check_msaa_quality_1_3 as *const () as usize
        );
        assert_eq!(dev_1_3[163], ddi_noop as *const () as usize);

        let mut dxgi_1_2 = [0usize; 15];
        fill_dxgi_base_funcs(dxgi_1_2.as_mut_ptr(), 0x000B_000F);
        assert!(dxgi_1_2.iter().all(|&f| f != 0));
        assert_eq!(dxgi_1_2[8], dxgi_ddi_blt1 as *const () as usize);
        assert_eq!(dxgi_1_2[11], dxgi_ddi_get_mpo_caps as *const () as usize);

        let mut dxgi_1_3 = [0usize; 18];
        fill_dxgi_base_funcs(dxgi_1_3.as_mut_ptr(), 0x000B_0010);
        assert!(dxgi_1_3.iter().all(|&f| f != 0));
        assert_eq!(dxgi_1_3[16], dxgi_ddi_present1 as *const () as usize);
        assert_eq!(
            dxgi_1_3[17],
            dxgi_ddi_check_present_duration_support as *const () as usize
        );

        let query_caps = |cap_type: u32, buf: &mut [u32]| -> i32 {
            let mut arg = [0u8; 32];
            unsafe {
                *(arg.as_mut_ptr() as *mut u32) = cap_type;
                *(arg.as_mut_ptr().add(16) as *mut *mut u8) = buf.as_mut_ptr().cast::<u8>();
                *(arg.as_mut_ptr().add(24) as *mut u32) = (buf.len() * 4) as u32;
                adapter_get_caps(0, arg.as_ptr())
            }
        };
        let mut fl = [0u32; 1];
        assert_eq!(query_caps(130, &mut fl), S_OK);
        assert_eq!(fl, [0x77]);
        let mut opts = [0xDEAD_BEEFu32; 2];
        assert_eq!(query_caps(131, &mut opts), S_OK);
        assert_eq!(opts, [1, 0]);
        for optional_cap in [132u32, 134, 136] {
            let mut out = [0xDEAD_BEEFu32; 2];
            assert_eq!(query_caps(optional_cap, &mut out), S_OK);
            assert_eq!(out, [0, 0]);
        }
        let mut marker = [0u32; 1];
        assert_eq!(query_caps(137, &mut marker), E_FAIL);

        assert_eq!(d3d11_format_ddi_caps(89), 0);
        let mut levels = 99u32;
        unsafe { ddi_check_msaa_quality_1_3(ptr::null_mut(), 87, 4, 1, &mut levels) };
        assert_eq!(levels, 0);
        unsafe { ddi_check_msaa_quality_1_3(ptr::null_mut(), 87, 4, 0, &mut levels) };
        assert_eq!(levels, 1);

        assert_eq!(d3d11_logic_op_to_gl(0), 0x1500);
        assert_eq!(d3d11_logic_op_to_gl(1), 0x150F);
        assert_eq!(d3d11_logic_op_to_gl(2), 0x1503);
        assert_eq!(d3d11_logic_op_to_gl(4), 0x1505);
        assert_eq!(d3d11_logic_op_to_gl(10), 0x1506);
        assert_eq!(d3d11_logic_op_to_gl(15), 0x150D);
        assert_eq!(d3d11_logic_op_to_gl(99), 0x1505);
    }

    #[test]
    fn km_escape_passes_adapter_handle_never_device_handle() {
        const FAKE_DEV: usize = 0x1111_2222;
        const FAKE_ADP: usize = 0x3333_4444;
        std::thread_local! {
            static CALLS: RefCell<Vec<(usize, usize)>> = const { RefCell::new(Vec::new()) };
            static REJECT_NULL: RefCell<bool> = const { RefCell::new(false) };
        }
        unsafe extern "win64" fn mock_escape(
            h_adapter: usize,
            p_esc: *const D3dddiCbEscape,
        ) -> i32 {
            let esc = unsafe { &*p_esc };
            CALLS.with(|c| c.borrow_mut().push((h_adapter, esc.h_device)));
            if h_adapter == 0 && REJECT_NULL.with(|r| *r.borrow()) {
                return E_INVALIDARG;
            }
            let pkt = esc.p_private_driver_data.cast::<u8>();
            let hdr_sz = core::mem::size_of::<GbWddmEscapeRead>();
            let mut hdr = unsafe { ptr::read_unaligned(pkt.cast::<GbWddmEscapeRead>()) };
            let n = hdr.byte_len as usize;
            for i in 0..n {
                unsafe { *pkt.add(hdr_sz + i) = (0xA0 + i) as u8 };
            }
            hdr.out_copied = n as u32;
            unsafe { ptr::write_unaligned(pkt.cast::<GbWddmEscapeRead>(), hdr) };
            S_OK
        }

        let cb = KmCallbacks {
            rt: FAKE_DEV,
            rt_adapter: FAKE_ADP,
            kmt: KmDeviceCallbacks {
                escape: Some(mock_escape),
                ..KmDeviceCallbacks::default()
            },
            present: None,
        };
        let mut dst = [0u8; 4];
        let mut pkt = [0u8; core::mem::size_of::<GbWddmEscapeRead>() + 4];
        CALLS.with(|c| c.borrow_mut().clear());
        REJECT_NULL.with(|r| *r.borrow_mut() = true);
        assert_eq!(
            unsafe { km_escape_copy_in(cb, 7, &mut dst, 4, 4, 1, &mut pkt, &mut []) },
            Ok(())
        );
        assert_eq!(dst, [0xA0, 0xA1, 0xA2, 0xA3]);
        assert_eq!(
            CALLS.with(|c| c.borrow().clone()),
            vec![(FAKE_ADP, FAKE_DEV)]
        );

        let cb_no_adp = KmCallbacks {
            rt_adapter: 0,
            ..cb
        };
        let mut dst2 = [0u8; 4];
        CALLS.with(|c| c.borrow_mut().clear());
        assert_eq!(
            unsafe { km_escape_copy_in(cb_no_adp, 7, &mut dst2, 4, 4, 1, &mut pkt, &mut []) },
            Err(E_INVALIDARG)
        );
        assert!(CALLS.with(|c| c.borrow().is_empty()));
    }

    #[test]
    fn text_targets_and_text_blending_route_the_shader_outputs() {
        let src = "#version 430 core\nlayout(location = 0) out vec4 o_rt0;\n\
                   layout(location = 1) out vec4 o_rt1;\nvoid main() {\n o_rt0 = vec4(0.5);\n}\n";
        assert_eq!(PixelOutputs::default().apply(src), src);
        let alpha = PixelOutputs {
            alpha_only: 1,
            ..Default::default()
        }
        .apply(src);
        assert!(alpha.contains("void gb_shader_main() {"));
        assert!(alpha.ends_with("void main() { gb_shader_main(); o_rt0 = vec4(o_rt0.a); }\n"));
        let dual = PixelOutputs {
            dual_source: true,
            ..Default::default()
        }
        .apply(src);
        assert!(dual.contains("layout(location = 0, index = 0) out vec4 o_rt0;"));
        assert!(dual.contains("layout(location = 0, index = 1) out vec4 o_rt1;"));

        // D3D11_BLEND_SRC1_COLOR and INV_SRC1_COLOR draw ClearType text.
        assert_eq!(d3d11_blend_to_gl(16), GL_SRC1_COLOR);
        assert_eq!(d3d11_blend_to_gl(17), GL_ONE_MINUS_SRC1_COLOR);
        assert_eq!(d3d11_alpha_blend_to_gl_red(7), GL_DST_COLOR);
        assert_eq!(d3d11_alpha_blend_to_gl_red(6), GL_ONE_MINUS_SRC_ALPHA);
        assert_eq!(d3d11_alpha_blend_to_gl_red(14), GL_CONSTANT_ALPHA);
    }

    #[test]
    fn virgl_fragment_glsl_rewrites_sample_mask_in() {
        let src = "#version 430 core\nvoid main() { uint m = uint(gl_SampleMaskIn[0]); }\n";
        assert_eq!(patch_virgl_fragment_glsl(false, src).as_ref(), src);
        assert_eq!(
            patch_virgl_fragment_glsl(true, src).as_ref(),
            "#version 430 core\nvoid main() { uint m = uint(1); }\n"
        );
        let unchanged = "#version 430 core\nvoid main() { gl_SampleMask[0] = 1; }\n";
        assert!(matches!(
            patch_virgl_fragment_glsl(true, unchanged),
            std::borrow::Cow::Borrowed(_)
        ));
    }
}
