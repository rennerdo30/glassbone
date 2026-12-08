//! Clean-room `dxgi.dll` + `d3d11.dll` Windows COM runtime backed directly by
//! Glassbone's Wayland ARGB8888 presentation layer.
//!
//! Implements real x86_64 Windows `extern "win64"` COM vtables for:
//! - `IDXGIFactory1`, `IDXGIAdapter1`, `IDXGISwapChain`
//! - `ID3D11Device`, `ID3D11DeviceContext`, `ID3D11Texture2D`, `ID3D11RenderTargetView`
//!
//! Apps calling `D3D11CreateDeviceAndSwapChain` + `ClearRenderTargetView` +
//! `Map`/`Unmap` + `IDXGISwapChain::Present` render live frames straight onto
//! the target `HWND`'s native Linux Wayland surface.

use crate::runtime::{SudGuard, write_wide_cstr};
use crate::user32::{present_hwnd_pixels, with_window_dc};
use core::ffi::c_void;
use core::ptr;
use std::collections::HashMap;
use std::sync::Mutex;

const S_OK: i32 = 0;
const E_INVALIDARG: i32 = -2_147_024_809; // 0x80070057
const DXGI_ERROR_NOT_FOUND: i32 = -2_005_270_526; // 0x887A0002
const D3D_FEATURE_LEVEL_11_1: u32 = 0xB100;

/* ---------------- Windows DXGI / D3D11 C Structs ---------------- */

#[repr(C)]
#[derive(Clone, Copy)]
struct DxgiModeDesc {
    width: u32,
    height: u32,
    refresh_num: u32,
    refresh_den: u32,
    format: u32,
    scanline_order: u32,
    scaling: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct DxgiSampleDesc {
    count: u32,
    quality: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct DxgiSwapChainDesc {
    buffer_desc: DxgiModeDesc,
    sample_desc: DxgiSampleDesc,
    buffer_usage: u32,
    buffer_count: u32,
    output_window: usize,
    windowed: i32,
    swap_effect: u32,
    flags: u32,
}

#[repr(C)]
struct DxgiAdapterDesc {
    description: [u16; 128],
    vendor_id: u32,
    device_id: u32,
    sub_sys_id: u32,
    revision: u32,
    dedicated_video_memory: usize,
    dedicated_system_memory: usize,
    shared_system_memory: usize,
    adapter_luid_low: u32,
    adapter_luid_high: i32,
}

#[repr(C)]
struct DxgiAdapterDesc1 {
    description: [u16; 128],
    vendor_id: u32,
    device_id: u32,
    sub_sys_id: u32,
    revision: u32,
    dedicated_video_memory: usize,
    dedicated_system_memory: usize,
    shared_system_memory: usize,
    adapter_luid_low: u32,
    adapter_luid_high: i32,
    flags: u32,
}

#[repr(C)]
struct D3d11Texture2dDesc {
    width: u32,
    height: u32,
    mip_levels: u32,
    array_size: u32,
    format: u32,
    sample_desc: DxgiSampleDesc,
    usage: u32,
    bind_flags: u32,
    cpu_access_flags: u32,
    misc_flags: u32,
}

#[repr(C)]
struct D3d11MappedSubresource {
    p_data: *mut c_void,
    row_pitch: u32,
    depth_pitch: u32,
}

/* ---------------- Runtime State ---------------- */

struct Tex2dState {
    width: u32,
    height: u32,
    pixels: Vec<u32>,
}

struct SwapChainState {
    hwnd: usize,
    tex_id: usize,
    desc: DxgiSwapChainDesc,
}

struct DxgiState {
    next_id: usize,
    textures: HashMap<usize, Tex2dState>,
    rtvs: HashMap<usize, usize>, // rtv_id -> tex_id
    swapchains: HashMap<usize, SwapChainState>,
}

static DXGI_STATE: Mutex<Option<DxgiState>> = Mutex::new(None);

fn with_dxgi<R>(f: impl FnOnce(&mut DxgiState) -> R) -> R {
    let mut g = DXGI_STATE.lock().unwrap();
    let st = g.get_or_insert_with(|| DxgiState {
        next_id: 1,
        textures: HashMap::new(),
        rtvs: HashMap::new(),
        swapchains: HashMap::new(),
    });
    f(st)
}

/* ---------------- COM Object Wrapper ---------------- */

#[repr(transparent)]
#[derive(Clone, Copy)]
struct VFn(*const c_void);
unsafe impl Sync for VFn {}

#[repr(C)]
struct ComObj {
    vtbl: *const VFn,
    id: usize,
    ref_count: u32,
}

fn alloc_com(vtbl: *const VFn, id: usize) -> *mut c_void {
    let boxed = Box::new(ComObj {
        vtbl,
        id,
        ref_count: 1,
    });
    Box::into_raw(boxed) as *mut c_void
}

unsafe extern "win64" fn com_query_interface(
    this: *mut ComObj,
    _riid: *const c_void,
    out: *mut *mut c_void,
) -> i32 {
    if !out.is_null() {
        unsafe { *out = this as *mut c_void };
    }
    S_OK
}

unsafe extern "win64" fn com_add_ref(this: *mut ComObj) -> u32 {
    if this.is_null() {
        return 0;
    }
    unsafe {
        (*this).ref_count = (*this).ref_count.saturating_add(1);
        (*this).ref_count
    }
}

unsafe extern "win64" fn com_release(this: *mut ComObj) -> u32 {
    if this.is_null() {
        return 0;
    }
    unsafe {
        (*this).ref_count = (*this).ref_count.saturating_sub(1);
        (*this).ref_count
    }
}

extern "win64" fn com_stub_ok() -> i32 {
    S_OK
}

/* ---------------- IDXGIAdapter1 VTable (11 slots) ---------------- */

unsafe extern "win64" fn adapter_enum_outputs(
    _this: *mut ComObj,
    _output: u32,
    out: *mut *mut c_void,
) -> i32 {
    if !out.is_null() {
        unsafe { *out = ptr::null_mut() };
    }
    DXGI_ERROR_NOT_FOUND
}

unsafe extern "win64" fn adapter_get_desc(_this: *mut ComObj, out: *mut DxgiAdapterDesc) -> i32 {
    let _g = SudGuard::enter();
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe {
        ptr::write_bytes(out, 0, 1);
        write_wide_cstr(
            (*out).description.as_mut_ptr(),
            128,
            "Glassbone Direct3D 11 / Wayland GPU",
        );
        (*out).vendor_id = 0x1AF4;
        (*out).device_id = 0x1050;
        (*out).dedicated_video_memory = 4 * 1024 * 1024 * 1024usize;
        (*out).shared_system_memory = 4 * 1024 * 1024 * 1024usize;
    }
    S_OK
}

unsafe extern "win64" fn adapter_get_desc1(_this: *mut ComObj, out: *mut DxgiAdapterDesc1) -> i32 {
    let _g = SudGuard::enter();
    if out.is_null() {
        return E_INVALIDARG;
    }
    unsafe {
        ptr::write_bytes(out, 0, 1);
        write_wide_cstr(
            (*out).description.as_mut_ptr(),
            128,
            "Glassbone Direct3D 11 / Wayland GPU",
        );
        (*out).vendor_id = 0x1AF4;
        (*out).device_id = 0x1050;
        (*out).dedicated_video_memory = 4 * 1024 * 1024 * 1024usize;
        (*out).shared_system_memory = 4 * 1024 * 1024 * 1024usize;
    }
    S_OK
}

static ADAPTER1_VTBL: [VFn; 12] = [
    VFn(com_query_interface as *const c_void), // 0 QueryInterface
    VFn(com_add_ref as *const c_void),         // 1 AddRef
    VFn(com_release as *const c_void),         // 2 Release
    VFn(com_stub_ok as *const c_void),         // 3 SetPrivateData
    VFn(com_stub_ok as *const c_void),         // 4 SetPrivateDataInterface
    VFn(com_stub_ok as *const c_void),         // 5 GetPrivateData
    VFn(com_stub_ok as *const c_void),         // 6 GetParent
    VFn(adapter_enum_outputs as *const c_void), // 7 EnumOutputs
    VFn(adapter_get_desc as *const c_void),    // 8 GetDesc (304 bytes, no flags overflow!)
    VFn(com_stub_ok as *const c_void),         // 9 CheckInterfaceSupport
    VFn(adapter_get_desc1 as *const c_void),   // 10 GetDesc1 (312 bytes)
    VFn(com_stub_ok as *const c_void),
];

/* ---------------- ID3D11Texture2D VTable (12 slots) ---------------- */

unsafe extern "win64" fn tex2d_get_desc(this: *mut ComObj, out: *mut D3d11Texture2dDesc) {
    let _g = SudGuard::enter();
    if this.is_null() || out.is_null() {
        return;
    }
    let id = unsafe { (*this).id };
    let (w, h) = with_dxgi(|st| {
        st.textures
            .get(&id)
            .map(|t| (t.width, t.height))
            .unwrap_or((640, 480))
    });
    unsafe {
        ptr::write_bytes(out, 0, 1);
        (*out).width = w;
        (*out).height = h;
        (*out).mip_levels = 1;
        (*out).array_size = 1;
        (*out).format = 87; // DXGI_FORMAT_B8G8R8A8_UNORM
        (*out).sample_desc = DxgiSampleDesc {
            count: 1,
            quality: 0,
        };
    }
}

static TEX2D_VTBL: [VFn; 12] = [
    VFn(com_query_interface as *const c_void), // 0
    VFn(com_add_ref as *const c_void),         // 1
    VFn(com_release as *const c_void),         // 2
    VFn(com_stub_ok as *const c_void),         // 3 GetDevice
    VFn(com_stub_ok as *const c_void),         // 4 GetPrivateData
    VFn(com_stub_ok as *const c_void),         // 5 SetPrivateData
    VFn(com_stub_ok as *const c_void),         // 6 SetPrivateDataInterface
    VFn(com_stub_ok as *const c_void),         // 7 GetType
    VFn(com_stub_ok as *const c_void),         // 8 SetEvictionPriority
    VFn(com_stub_ok as *const c_void),         // 9 GetEvictionPriority
    VFn(tex2d_get_desc as *const c_void),      // 10 GetDesc
    VFn(com_stub_ok as *const c_void),
];

/* ---------------- ID3D11RenderTargetView VTable (9 slots) ---------------- */

static RTV_VTBL: [VFn; 10] = [
    VFn(com_query_interface as *const c_void),
    VFn(com_add_ref as *const c_void),
    VFn(com_release as *const c_void),
    VFn(com_stub_ok as *const c_void),
    VFn(com_stub_ok as *const c_void),
    VFn(com_stub_ok as *const c_void),
    VFn(com_stub_ok as *const c_void),
    VFn(com_stub_ok as *const c_void),
    VFn(com_stub_ok as *const c_void),
    VFn(com_stub_ok as *const c_void),
];

/* ---------------- IDXGISwapChain VTable (18 slots) ---------------- */

unsafe extern "win64" fn swapchain_present(
    this: *mut ComObj,
    sync_interval: u32,
    _flags: u32,
) -> i32 {
    let _g = SudGuard::enter();
    if this.is_null() {
        return E_INVALIDARG;
    }
    let sc_id = unsafe { (*this).id };
    let blit = with_dxgi(|st| {
        let sc = st.swapchains.get(&sc_id)?;
        let tex = st.textures.get(&sc.tex_id)?;
        Some((sc.hwnd, tex.width, tex.height, tex.pixels.clone()))
    });
    if let Some((hwnd, tw, th, src_pixels)) = blit {
        present_hwnd_pixels(hwnd, tw, th, &src_pixels);
    }
    if sync_interval > 0 {
        std::thread::sleep(std::time::Duration::from_millis(16));
    }
    S_OK
}

unsafe extern "win64" fn swapchain_get_buffer(
    this: *mut ComObj,
    _buffer_idx: u32,
    _riid: *const c_void,
    out_surf: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if this.is_null() || out_surf.is_null() {
        return E_INVALIDARG;
    }
    let sc_id = unsafe { (*this).id };
    let tex_id = with_dxgi(|st| st.swapchains.get(&sc_id).map(|s| s.tex_id));
    if let Some(tid) = tex_id {
        unsafe { *out_surf = alloc_com(TEX2D_VTBL.as_ptr(), tid) };
        S_OK
    } else {
        E_INVALIDARG
    }
}

unsafe extern "win64" fn swapchain_get_desc(this: *mut ComObj, out: *mut DxgiSwapChainDesc) -> i32 {
    let _g = SudGuard::enter();
    if this.is_null() || out.is_null() {
        return E_INVALIDARG;
    }
    let sc_id = unsafe { (*this).id };
    if let Some(desc) = with_dxgi(|st| st.swapchains.get(&sc_id).map(|s| s.desc)) {
        unsafe { *out = desc };
        S_OK
    } else {
        E_INVALIDARG
    }
}

static SWAPCHAIN_VTBL: [VFn; 18] = [
    VFn(com_query_interface as *const c_void),  // 0
    VFn(com_add_ref as *const c_void),          // 1
    VFn(com_release as *const c_void),          // 2
    VFn(com_stub_ok as *const c_void),          // 3 SetPrivateData
    VFn(com_stub_ok as *const c_void),          // 4 SetPrivateDataInterface
    VFn(com_stub_ok as *const c_void),          // 5 GetPrivateData
    VFn(com_stub_ok as *const c_void),          // 6 GetParent
    VFn(com_stub_ok as *const c_void),          // 7 GetDevice
    VFn(swapchain_present as *const c_void),    // 8 Present
    VFn(swapchain_get_buffer as *const c_void), // 9 GetBuffer
    VFn(com_stub_ok as *const c_void),          // 10 SetFullscreenState
    VFn(com_stub_ok as *const c_void),          // 11 GetFullscreenState
    VFn(swapchain_get_desc as *const c_void),   // 12 GetDesc
    VFn(com_stub_ok as *const c_void),          // 13 ResizeBuffers
    VFn(com_stub_ok as *const c_void),          // 14 ResizeTarget
    VFn(com_stub_ok as *const c_void),          // 15 GetContainingOutput
    VFn(com_stub_ok as *const c_void),          // 16 GetFrameStatistics
    VFn(com_stub_ok as *const c_void),          // 17 GetLastPresentCount
];

/* ---------------- IDXGIFactory1 VTable (14 slots) ---------------- */

unsafe extern "win64" fn factory_enum_adapters1(
    _this: *mut ComObj,
    idx: u32,
    out_adapter: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if out_adapter.is_null() {
        return E_INVALIDARG;
    }
    if idx == 0 {
        unsafe { *out_adapter = alloc_com(ADAPTER1_VTBL.as_ptr(), 1) };
        S_OK
    } else {
        unsafe { *out_adapter = ptr::null_mut() };
        DXGI_ERROR_NOT_FOUND
    }
}

unsafe extern "win64" fn factory_create_swapchain(
    _this: *mut ComObj,
    _device: *mut c_void,
    desc_ptr: *const DxgiSwapChainDesc,
    out_sc: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if desc_ptr.is_null() || out_sc.is_null() {
        return E_INVALIDARG;
    }
    let desc = unsafe { *desc_ptr };
    let hwnd = desc.output_window;
    let mut w = desc.buffer_desc.width;
    let mut h = desc.buffer_desc.height;
    if w == 0 || h == 0 {
        with_window_dc(desc.output_window as *mut c_void, |_, _, ww, wh| {
            if w == 0 {
                w = ww;
            }
            if h == 0 {
                h = wh;
            }
        });
    }
    w = w.clamp(64, 4096);
    h = h.clamp(64, 4096);

    let sc_id = with_dxgi(|st| {
        let tex_id = st.next_id;
        st.next_id += 1;
        st.textures.insert(
            tex_id,
            Tex2dState {
                width: w,
                height: h,
                pixels: vec![0xFF10_141C; (w as usize) * (h as usize)],
            },
        );
        let sid = st.next_id;
        st.next_id += 1;
        let mut final_desc = desc;
        final_desc.buffer_desc.width = w;
        final_desc.buffer_desc.height = h;
        st.swapchains.insert(
            sid,
            SwapChainState {
                hwnd,
                tex_id,
                desc: final_desc,
            },
        );
        sid
    });
    unsafe { *out_sc = alloc_com(SWAPCHAIN_VTBL.as_ptr(), sc_id) };
    eprintln!(
        "[glassbone-dxgi] CreateSwapChain({w}x{h}, HWND=0x{hwnd:x}) -> IDXGISwapChain#{sc_id}"
    );
    S_OK
}

static FACTORY1_VTBL: [VFn; 14] = [
    VFn(com_query_interface as *const c_void),      // 0
    VFn(com_add_ref as *const c_void),              // 1
    VFn(com_release as *const c_void),              // 2
    VFn(com_stub_ok as *const c_void),              // 3 SetPrivateData
    VFn(com_stub_ok as *const c_void),              // 4 SetPrivateDataInterface
    VFn(com_stub_ok as *const c_void),              // 5 GetPrivateData
    VFn(com_stub_ok as *const c_void),              // 6 GetParent
    VFn(factory_enum_adapters1 as *const c_void),   // 7 EnumAdapters
    VFn(com_stub_ok as *const c_void),              // 8 MakeWindowAssociation
    VFn(com_stub_ok as *const c_void),              // 9 GetWindowAssociation
    VFn(factory_create_swapchain as *const c_void), // 10 CreateSwapChain
    VFn(com_stub_ok as *const c_void),              // 11 CreateSoftwareAdapter
    VFn(factory_enum_adapters1 as *const c_void),   // 12 EnumAdapters1
    VFn(com_stub_ok as *const c_void),              // 13 IsCurrent
];

/* ---------------- ID3D11DeviceContext VTable (60 slots) ---------------- */

unsafe extern "win64" fn ctx_map(
    _this: *mut ComObj,
    resource: *mut ComObj,
    _subres: u32,
    _map_type: u32,
    _map_flags: u32,
    out_mapped: *mut D3d11MappedSubresource,
) -> i32 {
    let _g = SudGuard::enter();
    if resource.is_null() || out_mapped.is_null() {
        return E_INVALIDARG;
    }
    let tid = unsafe { (*resource).id };
    let info = with_dxgi(|st| {
        st.textures.get_mut(&tid).map(|t| {
            (
                t.pixels.as_mut_ptr() as *mut c_void,
                t.width * 4,
                t.width * t.height * 4,
            )
        })
    });
    if let Some((ptr_data, row_pitch, depth_pitch)) = info {
        unsafe {
            (*out_mapped).p_data = ptr_data;
            (*out_mapped).row_pitch = row_pitch;
            (*out_mapped).depth_pitch = depth_pitch;
        }
        S_OK
    } else {
        E_INVALIDARG
    }
}

extern "win64" fn ctx_unmap(_this: *mut ComObj, _resource: *mut ComObj, _subres: u32) {}

unsafe extern "win64" fn ctx_copy_resource(_this: *mut ComObj, dst: *mut ComObj, src: *mut ComObj) {
    let _g = SudGuard::enter();
    if dst.is_null() || src.is_null() {
        return;
    }
    let did = unsafe { (*dst).id };
    let sid = unsafe { (*src).id };
    with_dxgi(|st| {
        let Some(src_px) = st.textures.get(&sid).map(|t| t.pixels.clone()) else {
            return;
        };
        if let Some(dt) = st.textures.get_mut(&did) {
            let n = dt.pixels.len().min(src_px.len());
            dt.pixels[..n].copy_from_slice(&src_px[..n]);
        }
    });
}

unsafe extern "win64" fn ctx_clear_rtv(
    _this: *mut ComObj,
    rtv: *mut ComObj,
    rgba: *const [f32; 4],
) {
    let _g = SudGuard::enter();
    if rtv.is_null() || rgba.is_null() {
        return;
    }
    let rtv_id = unsafe { (*rtv).id };
    let c = unsafe { *rgba };
    let r = (c[0].clamp(0.0, 1.0) * 255.0) as u32;
    let g = (c[1].clamp(0.0, 1.0) * 255.0) as u32;
    let b = (c[2].clamp(0.0, 1.0) * 255.0) as u32;
    let xrgb = 0xFF00_0000 | (r << 16) | (g << 8) | b;
    with_dxgi(|st| {
        if let Some(&tid) = st.rtvs.get(&rtv_id)
            && let Some(tex) = st.textures.get_mut(&tid)
        {
            tex.pixels.fill(xrgb);
        }
    });
}

static D3D11_CTX_VTBL: [VFn; 60] = {
    let mut t = [VFn(com_stub_ok as *const c_void); 60];
    t[0] = VFn(com_query_interface as *const c_void);
    t[1] = VFn(com_add_ref as *const c_void);
    t[2] = VFn(com_release as *const c_void);
    t[14] = VFn(ctx_map as *const c_void);
    t[15] = VFn(ctx_unmap as *const c_void);
    t[47] = VFn(ctx_copy_resource as *const c_void);
    t[50] = VFn(ctx_clear_rtv as *const c_void);
    t
};

/* ---------------- ID3D11Device VTable (44 slots) ---------------- */

unsafe extern "win64" fn dev_create_texture2d(
    _this: *mut ComObj,
    desc: *const D3d11Texture2dDesc,
    _init: *const c_void,
    out_tex: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if desc.is_null() || out_tex.is_null() {
        return E_INVALIDARG;
    }
    let d = unsafe { &*desc };
    let w = d.width.clamp(1, 4096);
    let h = d.height.clamp(1, 4096);
    let tid = with_dxgi(|st| {
        let id = st.next_id;
        st.next_id += 1;
        st.textures.insert(
            id,
            Tex2dState {
                width: w,
                height: h,
                pixels: vec![0xFF00_0000; (w as usize) * (h as usize)],
            },
        );
        id
    });
    unsafe { *out_tex = alloc_com(TEX2D_VTBL.as_ptr(), tid) };
    S_OK
}

unsafe extern "win64" fn dev_create_rtv(
    _this: *mut ComObj,
    res: *mut ComObj,
    _desc: *const c_void,
    out_rtv: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if res.is_null() || out_rtv.is_null() {
        return E_INVALIDARG;
    }
    let tid = unsafe { (*res).id };
    let rtv_id = with_dxgi(|st| {
        let id = st.next_id;
        st.next_id += 1;
        st.rtvs.insert(id, tid);
        id
    });
    unsafe { *out_rtv = alloc_com(RTV_VTBL.as_ptr(), rtv_id) };
    S_OK
}

extern "win64" fn dev_get_feature_level(_this: *mut ComObj) -> u32 {
    D3D_FEATURE_LEVEL_11_1
}

unsafe extern "win64" fn dev_get_immediate_context(_this: *mut ComObj, out_ctx: *mut *mut c_void) {
    let _g = SudGuard::enter();
    if !out_ctx.is_null() {
        unsafe { *out_ctx = alloc_com(D3D11_CTX_VTBL.as_ptr(), 1) };
    }
}

static D3D11_DEV_VTBL: [VFn; 44] = {
    let mut t = [VFn(com_stub_ok as *const c_void); 44];
    t[0] = VFn(com_query_interface as *const c_void);
    t[1] = VFn(com_add_ref as *const c_void);
    t[2] = VFn(com_release as *const c_void);
    t[5] = VFn(dev_create_texture2d as *const c_void);
    t[9] = VFn(dev_create_rtv as *const c_void);
    t[37] = VFn(dev_get_feature_level as *const c_void);
    t[40] = VFn(dev_get_immediate_context as *const c_void);
    t
};

/* ---------------- DLL Entry Exports (`dxgi.dll` & `d3d11.dll`) ---------------- */

unsafe extern "win64" fn dxgi_create_factory1(
    _riid: *const c_void,
    out_factory: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if out_factory.is_null() {
        return E_INVALIDARG;
    }
    unsafe { *out_factory = alloc_com(FACTORY1_VTBL.as_ptr(), 1) };
    S_OK
}

unsafe extern "win64" fn dxgi_create_factory2(
    _flags: u32,
    riid: *const c_void,
    out_factory: *mut *mut c_void,
) -> i32 {
    unsafe { dxgi_create_factory1(riid, out_factory) }
}

#[allow(clippy::too_many_arguments)]
unsafe extern "win64" fn d3d11_create_device(
    _adapter: *mut c_void,
    _driver_type: u32,
    _software: *mut c_void,
    _flags: u32,
    _levels: *const u32,
    _num_levels: u32,
    _sdk_ver: u32,
    out_dev: *mut *mut c_void,
    out_level: *mut u32,
    out_ctx: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if !out_dev.is_null() {
        unsafe { *out_dev = alloc_com(D3D11_DEV_VTBL.as_ptr(), 1) };
    }
    if !out_level.is_null() {
        unsafe { *out_level = D3D_FEATURE_LEVEL_11_1 };
    }
    if !out_ctx.is_null() {
        unsafe { *out_ctx = alloc_com(D3D11_CTX_VTBL.as_ptr(), 1) };
    }
    S_OK
}

#[allow(clippy::too_many_arguments)]
unsafe extern "win64" fn d3d11_create_device_and_swapchain(
    adapter: *mut c_void,
    driver_type: u32,
    software: *mut c_void,
    flags: u32,
    levels: *const u32,
    num_levels: u32,
    sdk_ver: u32,
    sc_desc: *const DxgiSwapChainDesc,
    out_sc: *mut *mut c_void,
    out_dev: *mut *mut c_void,
    out_level: *mut u32,
    out_ctx: *mut *mut c_void,
) -> i32 {
    let hr = unsafe {
        d3d11_create_device(
            adapter,
            driver_type,
            software,
            flags,
            levels,
            num_levels,
            sdk_ver,
            out_dev,
            out_level,
            out_ctx,
        )
    };
    if hr != S_OK {
        return hr;
    }
    if !sc_desc.is_null() && !out_sc.is_null() {
        let dev = if out_dev.is_null() {
            ptr::null_mut()
        } else {
            unsafe { *out_dev }
        };
        return unsafe { factory_create_swapchain(ptr::null_mut(), dev, sc_desc, out_sc) };
    }
    S_OK
}

pub fn resolve_dxgi_d3d11_shim(dll: &str, sym: &str) -> Option<u64> {
    if dll.eq_ignore_ascii_case("dxgi.dll") {
        let addr: usize = match sym {
            "CreateDXGIFactory" | "CreateDXGIFactory1" => {
                dxgi_create_factory1 as *const () as usize
            }
            "CreateDXGIFactory2" => dxgi_create_factory2 as *const () as usize,
            _ => return None,
        };
        return Some(addr as u64);
    }
    if dll.eq_ignore_ascii_case("d3d11.dll") {
        let addr: usize = match sym {
            "D3D11CreateDevice" => d3d11_create_device as *const () as usize,
            "D3D11CreateDeviceAndSwapChain" => {
                d3d11_create_device_and_swapchain as *const () as usize
            }
            _ => return None,
        };
        return Some(addr as u64);
    }
    None
}
