//! Clean-room Windows `vulkan-1.dll` → Linux `libvulkan.so.1` bridge.
//!
//! Vulkan 1.x C structs are binary-identical across Windows x64 and Linux x64.
//! This module bridges `extern "win64"` calls to Linux SysV `extern "C"` calls
//! in `libvulkan.so.1` via a universal x86-64 Win64→SysV trampoline arena, and
//! translates `VK_KHR_win32_surface` ↔ `VK_EXT_headless_surface` with real-time
//! swapchain readback directly onto Glassbone's native Wayland `HWND` window.

use crate::runtime::{
    MAP_ANONYMOUS, MAP_FAILED, MAP_PRIVATE, PROT_EXEC, PROT_READ, PROT_WRITE, SUD_ALLOW, SudGuard,
    mmap, read_ansi_cstr, sud_set, sud_swap, write_ansi_cstr,
};
use crate::user32::{get_hwnd_size, present_hwnd_now, with_window_dc};
use core::arch::naked_asm;
use core::ffi::{c_char, c_int, c_void};
use core::ptr;
use std::collections::HashMap;
use std::ffi::CString;
use std::sync::Mutex;

const RTLD_LAZY: c_int = 1;
const VK_SUCCESS: i32 = 0;
const VK_INCOMPLETE: i32 = 5;
const VK_ERROR_INITIALIZATION_FAILED: i32 = -3;

const VIRTUAL_INSTANCE: u64 = 0x564B_0001_0000_0001;
const VIRTUAL_PHYS_DEV: u64 = 0x564B_0002_0000_0001;
const VIRTUAL_DEVICE: u64 = 0x564B_0003_0000_0001;
const VIRTUAL_QUEUE: u64 = 0x564B_0004_0000_0001;
const VIRTUAL_SURFACE: u64 = 0x564B_0005_0000_0001;

// Vulkan constants for swapchain image readback
const VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO: u32 = 12;
const VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO: u32 = 5;
const VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO: u32 = 39;
const VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO: u32 = 40;
const VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO: u32 = 42;
const VK_STRUCTURE_TYPE_SUBMIT_INFO: u32 = 4;
const VK_STRUCTURE_TYPE_FENCE_CREATE_INFO: u32 = 8;
const VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER: u32 = 45;
const VK_STRUCTURE_TYPE_HEADLESS_SURFACE_CREATE_INFO_EXT: u32 = 1_000_256_000;

const VK_IMAGE_USAGE_TRANSFER_SRC_BIT: u32 = 0x0000_0001;
const VK_BUFFER_USAGE_TRANSFER_DST_BIT: u32 = 0x0000_0002;
const VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT: u32 = 0x0000_0002;
const VK_MEMORY_PROPERTY_HOST_COHERENT_BIT: u32 = 0x0000_0004;
const VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL: u32 = 6;
const VK_IMAGE_LAYOUT_PRESENT_SRC_KHR: u32 = 1_000_001_002;
const VK_PIPELINE_STAGE_TRANSFER_BIT: u32 = 0x0000_1000;
const VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT: u32 = 0x0000_2000;
const VK_PIPELINE_STAGE_ALL_COMMANDS_BIT: u32 = 0x0001_0000;
const VK_ACCESS_TRANSFER_READ_BIT: u32 = 0x0000_0800;
const VK_ACCESS_MEMORY_READ_BIT: u32 = 0x0000_8000;
const VK_QUEUE_FAMILY_IGNORED: u32 = u32::MAX;

unsafe extern "C" {
    fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
}

/* ---------------- Universal Win64 -> Linux SysV x86-64 Trampoline ---------------- */

#[unsafe(no_mangle)]
extern "C" fn gb_vk_enter_linux() -> u32 {
    sud_swap(SUD_ALLOW) as u32
}

#[unsafe(no_mangle)]
extern "C" fn gb_vk_leave_linux(prev: u32) {
    sud_set(prev as u8);
}

#[unsafe(naked)]
unsafe extern "C" fn gb_vk_win64_to_sysv() {
    naked_asm!(
        "push rbp",
        "mov rbp, rsp",
        "push rbx",
        "push rdi",
        "push rsi",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "sub rsp, 0x108",
        "movaps [rsp + 0x60], xmm6",
        "movaps [rsp + 0x70], xmm7",
        "movaps [rsp + 0x80], xmm8",
        "movaps [rsp + 0x90], xmm9",
        "movaps [rsp + 0xa0], xmm10",
        "movaps [rsp + 0xb0], xmm11",
        "movaps [rsp + 0xc0], xmm12",
        "movaps [rsp + 0xd0], xmm13",
        "movaps [rsp + 0xe0], xmm14",
        "movaps [rsp + 0xf0], xmm15",
        "mov r12, rax",
        "mov [rsp + 0x38], rcx",
        "mov [rsp + 0x40], rdx",
        "mov [rsp + 0x48], r8",
        "mov [rsp + 0x50], r9",
        "call {enter}",
        "mov r13d, eax",
        "mov rdi, [rsp + 0x38]",
        "mov rsi, [rsp + 0x40]",
        "mov rdx, [rsp + 0x48]",
        "mov rcx, [rsp + 0x50]",
        "mov r8,  [rbp + 0x30]",
        "mov r9,  [rbp + 0x38]",
        "mov rax, [rbp + 0x40]",
        "mov [rsp + 0x00], rax",
        "mov rax, [rbp + 0x48]",
        "mov [rsp + 0x08], rax",
        "mov rax, [rbp + 0x50]",
        "mov [rsp + 0x10], rax",
        "mov rax, [rbp + 0x58]",
        "mov [rsp + 0x18], rax",
        "mov rax, [rbp + 0x60]",
        "mov [rsp + 0x20], rax",
        "mov rax, [rbp + 0x68]",
        "mov [rsp + 0x28], rax",
        "call r12",
        "mov rbx, rax",
        "mov edi, r13d",
        "call {leave}",
        "mov rax, rbx",
        "movaps xmm6,  [rsp + 0x60]",
        "movaps xmm7,  [rsp + 0x70]",
        "movaps xmm8,  [rsp + 0x80]",
        "movaps xmm9,  [rsp + 0x90]",
        "movaps xmm10, [rsp + 0xa0]",
        "movaps xmm11, [rsp + 0xb0]",
        "movaps xmm12, [rsp + 0xc0]",
        "movaps xmm13, [rsp + 0xd0]",
        "movaps xmm14, [rsp + 0xe0]",
        "movaps xmm15, [rsp + 0xf0]",
        "add rsp, 0x108",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rsi",
        "pop rdi",
        "pop rbx",
        "pop rbp",
        "ret",
        enter = sym gb_vk_enter_linux,
        leave = sym gb_vk_leave_linux,
    );
}

struct ThunkArena {
    base: *mut u8,
    used: usize,
    cap: usize,
    cache: HashMap<usize, usize>,
}
unsafe impl Send for ThunkArena {}

static THUNK_ARENA: Mutex<Option<ThunkArena>> = Mutex::new(None);

fn wrap_sysv_fn(sysv_ptr: *mut c_void) -> *mut c_void {
    if sysv_ptr.is_null() {
        return ptr::null_mut();
    }
    let key = sysv_ptr as usize;
    let Ok(mut guard) = THUNK_ARENA.lock() else {
        return ptr::null_mut();
    };
    let arena = guard.get_or_insert_with(|| {
        let cap = 64 * 1024;
        let p = unsafe {
            mmap(
                ptr::null_mut(),
                cap,
                PROT_READ | PROT_WRITE | PROT_EXEC,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        ThunkArena {
            base: if p == MAP_FAILED {
                ptr::null_mut()
            } else {
                p as *mut u8
            },
            used: 0,
            cap,
            cache: HashMap::new(),
        }
    });
    if let Some(&existing) = arena.cache.get(&key) {
        return existing as *mut c_void;
    }
    if arena.base.is_null() || arena.used + 32 > arena.cap {
        return ptr::null_mut();
    }
    let stub = unsafe { arena.base.add(arena.used) };
    let disp = gb_vk_win64_to_sysv as *const () as usize as u64;
    let target = key as u64;
    let mut code = [0u8; 24];
    code[0] = 0x48;
    code[1] = 0xB8;
    code[2..10].copy_from_slice(&target.to_le_bytes());
    code[10] = 0x49;
    code[11] = 0xBB;
    code[12..20].copy_from_slice(&disp.to_le_bytes());
    code[20] = 0x41;
    code[21] = 0xFF;
    code[22] = 0xE3;
    code[23] = 0xCC;
    unsafe {
        ptr::copy_nonoverlapping(code.as_ptr(), stub, 24);
    }
    arena.used += 24;
    let addr = stub as usize;
    arena.cache.insert(key, addr);
    addr as *mut c_void
}

/* ---------------- Explicit Float-Arg Vulkan Wrappers ---------------- */

type SysCmdSetLineWidth = unsafe extern "C" fn(*mut c_void, f32);
type SysCmdSetDepthBias = unsafe extern "C" fn(*mut c_void, f32, f32, f32);
type SysCmdSetDepthBounds = unsafe extern "C" fn(*mut c_void, f32, f32);

static FLOAT_FNS: Mutex<(
    Option<SysCmdSetLineWidth>,
    Option<SysCmdSetDepthBias>,
    Option<SysCmdSetDepthBounds>,
)> = Mutex::new((None, None, None));

unsafe extern "win64" fn win_vk_cmd_set_line_width(cmd: *mut c_void, width: f32) {
    let _g = SudGuard::enter();
    if let Ok(g) = FLOAT_FNS.lock()
        && let Some(f) = g.0
    {
        unsafe { f(cmd, width) };
    }
}

unsafe extern "win64" fn win_vk_cmd_set_depth_bias(cmd: *mut c_void, c: f32, cl: f32, s: f32) {
    let _g = SudGuard::enter();
    if let Ok(g) = FLOAT_FNS.lock()
        && let Some(f) = g.1
    {
        unsafe { f(cmd, c, cl, s) };
    }
}

unsafe extern "win64" fn win_vk_cmd_set_depth_bounds(cmd: *mut c_void, min_d: f32, max_d: f32) {
    let _g = SudGuard::enter();
    if let Ok(g) = FLOAT_FNS.lock()
        && let Some(f) = g.2
    {
        unsafe { f(cmd, min_d, max_d) };
    }
}

/* ---------------- Linux libvulkan.so.1 Function Table ---------------- */

type SysVkGetInstanceProcAddr = unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void;
type SysVkGetDeviceProcAddr = unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void;
type SysVkEnumInstVer = unsafe extern "C" fn(*mut u32) -> i32;
type SysVkEnumInstExt = unsafe extern "C" fn(*const c_char, *mut u32, *mut VkExtensionProps) -> i32;
type SysVkCreateInstance =
    unsafe extern "C" fn(*const VkInstanceCreateInfo, *const c_void, *mut *mut c_void) -> i32;
type SysVkDestroyInstance = unsafe extern "C" fn(*mut c_void, *const c_void);
type SysVkEnumPhysDevs = unsafe extern "C" fn(*mut c_void, *mut u32, *mut *mut c_void) -> i32;
type SysVkGetPhysDevProps = unsafe extern "C" fn(*mut c_void, *mut u8);
type SysVkGetPhysDevMemProps = unsafe extern "C" fn(*mut c_void, *mut VkPhysDevMemProps);
type SysVkGetPhysDevQueueFam = unsafe extern "C" fn(*mut c_void, *mut u32, *mut u8);
type SysVkCreateDevice =
    unsafe extern "C" fn(*mut c_void, *const c_void, *const c_void, *mut *mut c_void) -> i32;
type SysVkDestroyDevice = unsafe extern "C" fn(*mut c_void, *const c_void);
type SysVkGetDeviceQueue = unsafe extern "C" fn(*mut c_void, u32, u32, *mut *mut c_void);
type SysVkDeviceWaitIdle = unsafe extern "C" fn(*mut c_void) -> i32;

type SysVkCreateHeadlessSurfaceEXT = unsafe extern "C" fn(
    *mut c_void,
    *const VkHeadlessSurfaceCreateInfoEXT,
    *const c_void,
    *mut u64,
) -> i32;
type SysVkDestroySurfaceKHR = unsafe extern "C" fn(*mut c_void, u64, *const c_void);
type SysVkGetPhysDevSurfaceCapsKHR = unsafe extern "C" fn(*mut c_void, u64, *mut u8) -> i32;
type SysVkCreateSwapchainKHR = unsafe extern "C" fn(
    *mut c_void,
    *const VkSwapchainCreateInfoKHR,
    *const c_void,
    *mut u64,
) -> i32;
type SysVkDestroySwapchainKHR = unsafe extern "C" fn(*mut c_void, u64, *const c_void);
type SysVkGetSwapchainImagesKHR = unsafe extern "C" fn(*mut c_void, u64, *mut u32, *mut u64) -> i32;
type SysVkQueuePresentKHR = unsafe extern "C" fn(*mut c_void, *const VkPresentInfoKHR) -> i32;

type SysVkCreateBuffer =
    unsafe extern "C" fn(*mut c_void, *const VkBufferCreateInfo, *const c_void, *mut u64) -> i32;
type SysVkDestroyBuffer = unsafe extern "C" fn(*mut c_void, u64, *const c_void);
type SysVkGetBufferMemoryReqs = unsafe extern "C" fn(*mut c_void, u64, *mut VkMemoryRequirements);
type SysVkAllocateMemory =
    unsafe extern "C" fn(*mut c_void, *const VkMemoryAllocateInfo, *const c_void, *mut u64) -> i32;
type SysVkFreeMemory = unsafe extern "C" fn(*mut c_void, u64, *const c_void);
type SysVkBindBufferMemory = unsafe extern "C" fn(*mut c_void, u64, u64, u64) -> i32;
type SysVkMapMemory =
    unsafe extern "C" fn(*mut c_void, u64, u64, u64, u32, *mut *mut c_void) -> i32;
type SysVkUnmapMemory = unsafe extern "C" fn(*mut c_void, u64);
type SysVkCreateCommandPool = unsafe extern "C" fn(
    *mut c_void,
    *const VkCommandPoolCreateInfo,
    *const c_void,
    *mut u64,
) -> i32;
type SysVkDestroyCommandPool = unsafe extern "C" fn(*mut c_void, u64, *const c_void);
type SysVkAllocateCommandBuffers =
    unsafe extern "C" fn(*mut c_void, *const VkCommandBufferAllocateInfo, *mut *mut c_void) -> i32;
type SysVkBeginCommandBuffer =
    unsafe extern "C" fn(*mut c_void, *const VkCommandBufferBeginInfo) -> i32;
type SysVkEndCommandBuffer = unsafe extern "C" fn(*mut c_void) -> i32;
type SysVkResetCommandBuffer = unsafe extern "C" fn(*mut c_void, u32) -> i32;
type SysVkCmdPipelineBarrier = unsafe extern "C" fn(
    *mut c_void,
    u32,
    u32,
    u32,
    u32,
    *const c_void,
    u32,
    *const c_void,
    u32,
    *const VkImageMemoryBarrier,
);
type SysVkCmdCopyImageToBuffer =
    unsafe extern "C" fn(*mut c_void, u64, u32, u64, u32, *const VkBufferImageCopy);
type SysVkCreateFence =
    unsafe extern "C" fn(*mut c_void, *const VkFenceCreateInfo, *const c_void, *mut u64) -> i32;
type SysVkDestroyFence = unsafe extern "C" fn(*mut c_void, u64, *const c_void);
type SysVkWaitForFences = unsafe extern "C" fn(*mut c_void, u32, *const u64, u32, u64) -> i32;
type SysVkResetFences = unsafe extern "C" fn(*mut c_void, u32, *const u64) -> i32;
type SysVkQueueSubmit = unsafe extern "C" fn(*mut c_void, u32, *const VkSubmitInfo, u64) -> i32;

/* ---------------- Vulkan C ABI Structs (x86-64) ---------------- */

#[repr(C)]
#[derive(Clone, Copy)]
struct VkExtensionProps {
    extension_name: [u8; 256],
    spec_version: u32,
}

#[repr(C)]
struct VkInstanceCreateInfo {
    s_type: u32,
    _pad0: u32,
    p_next: *const c_void,
    flags: u32,
    _pad1: u32,
    p_application_info: *const c_void,
    enabled_layer_count: u32,
    _pad2: u32,
    pp_enabled_layer_names: *const *const c_char,
    enabled_extension_count: u32,
    _pad3: u32,
    pp_enabled_extension_names: *const *const c_char,
}

#[repr(C)]
struct VkWin32SurfaceCreateInfoKHR {
    s_type: u32,
    _pad0: u32,
    p_next: *const c_void,
    flags: u32,
    _pad1: u32,
    hinstance: *mut c_void,
    hwnd: *mut c_void,
}

#[repr(C)]
struct VkHeadlessSurfaceCreateInfoEXT {
    s_type: u32,
    _pad0: u32,
    p_next: *const c_void,
    flags: u32,
    _pad1: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VkSwapchainCreateInfoKHR {
    s_type: u32,
    _pad0: u32,
    p_next: *const c_void,
    flags: u32,
    _pad1: u32,
    surface: u64,
    min_image_count: u32,
    image_format: u32,
    image_color_space: u32,
    image_width: u32,
    image_height: u32,
    image_array_layers: u32,
    image_usage: u32,
    image_sharing_mode: u32,
    queue_family_index_count: u32,
    _pad2: u32,
    p_queue_family_indices: *const u32,
    pre_transform: u32,
    composite_alpha: u32,
    present_mode: u32,
    clipped: u32,
    old_swapchain: u64,
}

#[repr(C)]
struct VkPresentInfoKHR {
    s_type: u32,
    _pad0: u32,
    p_next: *const c_void,
    wait_semaphore_count: u32,
    _pad1: u32,
    p_wait_semaphores: *const u64,
    swapchain_count: u32,
    _pad2: u32,
    p_swapchains: *const u64,
    p_image_indices: *const u32,
    p_results: *mut i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VkMemoryType {
    property_flags: u32,
    heap_index: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VkMemoryHeap {
    size: u64,
    flags: u32,
    _pad: u32,
}

#[repr(C)]
struct VkPhysDevMemProps {
    memory_type_count: u32,
    memory_types: [VkMemoryType; 32],
    memory_heap_count: u32,
    _pad: u32,
    memory_heaps: [VkMemoryHeap; 16],
}

#[repr(C)]
struct VkBufferCreateInfo {
    s_type: u32,
    _pad0: u32,
    p_next: *const c_void,
    flags: u32,
    _pad1: u32,
    size: u64,
    usage: u32,
    sharing_mode: u32,
    queue_family_index_count: u32,
    _pad2: u32,
    p_queue_family_indices: *const u32,
}

#[repr(C)]
struct VkMemoryRequirements {
    size: u64,
    alignment: u64,
    memory_type_bits: u32,
    _pad: u32,
}

#[repr(C)]
struct VkMemoryAllocateInfo {
    s_type: u32,
    _pad0: u32,
    p_next: *const c_void,
    allocation_size: u64,
    memory_type_index: u32,
    _pad1: u32,
}

#[repr(C)]
struct VkCommandPoolCreateInfo {
    s_type: u32,
    _pad0: u32,
    p_next: *const c_void,
    flags: u32,
    queue_family_index: u32,
}

#[repr(C)]
struct VkCommandBufferAllocateInfo {
    s_type: u32,
    _pad0: u32,
    p_next: *const c_void,
    command_pool: u64,
    level: u32,
    command_buffer_count: u32,
}

#[repr(C)]
struct VkCommandBufferBeginInfo {
    s_type: u32,
    _pad0: u32,
    p_next: *const c_void,
    flags: u32,
    _pad1: u32,
    p_inheritance_info: *const c_void,
}

#[repr(C)]
struct VkFenceCreateInfo {
    s_type: u32,
    _pad0: u32,
    p_next: *const c_void,
    flags: u32,
    _pad1: u32,
}

#[repr(C)]
struct VkImageSubresourceRange {
    aspect_mask: u32,
    base_mip_level: u32,
    level_count: u32,
    base_array_layer: u32,
    layer_count: u32,
}

#[repr(C)]
struct VkImageMemoryBarrier {
    s_type: u32,
    _pad0: u32,
    p_next: *const c_void,
    src_access_mask: u32,
    dst_access_mask: u32,
    old_layout: u32,
    new_layout: u32,
    src_queue_family_index: u32,
    dst_queue_family_index: u32,
    image: u64,
    subresource_range: VkImageSubresourceRange,
    _pad1: u32,
}

#[repr(C)]
struct VkBufferImageCopy {
    buffer_offset: u64,
    buffer_row_length: u32,
    buffer_image_height: u32,
    aspect_mask: u32,
    mip_level: u32,
    base_array_layer: u32,
    layer_count: u32,
    offset_x: i32,
    offset_y: i32,
    offset_z: i32,
    extent_w: u32,
    extent_h: u32,
    extent_d: u32,
}

#[repr(C)]
struct VkSubmitInfo {
    s_type: u32,
    _pad0: u32,
    p_next: *const c_void,
    wait_semaphore_count: u32,
    _pad1: u32,
    p_wait_semaphores: *const u64,
    p_wait_dst_stage_mask: *const u32,
    command_buffer_count: u32,
    _pad2: u32,
    p_command_buffers: *const *mut c_void,
    signal_semaphore_count: u32,
    _pad3: u32,
    p_signal_semaphores: *const u64,
}

/* ---------------- Runtime State ---------------- */

struct LinuxVulkan {
    lib_handle: *mut c_void,
    get_inst_proc: SysVkGetInstanceProcAddr,
    get_dev_proc: SysVkGetDeviceProcAddr,
    enum_inst_ver: Option<SysVkEnumInstVer>,
    enum_inst_ext: Option<SysVkEnumInstExt>,
    create_instance: SysVkCreateInstance,
    destroy_instance: SysVkDestroyInstance,
    enum_phys_devs: SysVkEnumPhysDevs,
    get_phys_dev_props: SysVkGetPhysDevProps,
    get_phys_dev_mem_props: Option<SysVkGetPhysDevMemProps>,
    get_phys_dev_qfam: SysVkGetPhysDevQueueFam,
    create_device: SysVkCreateDevice,
    destroy_device: SysVkDestroyDevice,
    get_device_queue: SysVkGetDeviceQueue,
    device_wait_idle: SysVkDeviceWaitIdle,
}
unsafe impl Send for LinuxVulkan {}

struct DeviceMeta {
    phys: usize,
    queue_family: u32,
    create_swapchain: Option<SysVkCreateSwapchainKHR>,
    destroy_swapchain: Option<SysVkDestroySwapchainKHR>,
    get_swapchain_images: Option<SysVkGetSwapchainImagesKHR>,
    queue_present: Option<SysVkQueuePresentKHR>,
    create_buffer: Option<SysVkCreateBuffer>,
    destroy_buffer: Option<SysVkDestroyBuffer>,
    get_buf_mem_reqs: Option<SysVkGetBufferMemoryReqs>,
    alloc_memory: Option<SysVkAllocateMemory>,
    free_memory: Option<SysVkFreeMemory>,
    bind_buf_mem: Option<SysVkBindBufferMemory>,
    map_memory: Option<SysVkMapMemory>,
    unmap_memory: Option<SysVkUnmapMemory>,
    create_cmd_pool: Option<SysVkCreateCommandPool>,
    destroy_cmd_pool: Option<SysVkDestroyCommandPool>,
    alloc_cmd_bufs: Option<SysVkAllocateCommandBuffers>,
    begin_cmd_buf: Option<SysVkBeginCommandBuffer>,
    end_cmd_buf: Option<SysVkEndCommandBuffer>,
    reset_cmd_buf: Option<SysVkResetCommandBuffer>,
    cmd_barrier: Option<SysVkCmdPipelineBarrier>,
    cmd_copy_img_to_buf: Option<SysVkCmdCopyImageToBuffer>,
    create_fence: Option<SysVkCreateFence>,
    destroy_fence: Option<SysVkDestroyFence>,
    wait_fences: Option<SysVkWaitForFences>,
    reset_fences: Option<SysVkResetFences>,
    queue_submit: Option<SysVkQueueSubmit>,
}
unsafe impl Send for DeviceMeta {}

struct SwapchainState {
    dev: usize,
    hwnd: usize,
    width: u32,
    height: u32,
    format: u32,
    images: Vec<u64>,
    staging_buf: u64,
    staging_mem: u64,
    staging_ptr: *mut u32,
    cmd_pool: u64,
    cmd_buf: *mut c_void,
    fence: u64,
    frames_presented: u64,
}
unsafe impl Send for SwapchainState {}

struct VkBridgeState {
    surf_to_hwnd: HashMap<u64, usize>,
    inst_surface_caps: HashMap<usize, SysVkGetPhysDevSurfaceCapsKHR>,
    inst_destroy_surf: HashMap<usize, SysVkDestroySurfaceKHR>,
    inst_create_headless: HashMap<usize, SysVkCreateHeadlessSurfaceEXT>,
    phys_to_inst: HashMap<usize, usize>,
    devices: HashMap<usize, DeviceMeta>,
    swapchains: HashMap<u64, SwapchainState>,
}
unsafe impl Send for VkBridgeState {}

enum VkLoaderState {
    Unloaded,
    Loaded(LinuxVulkan),
    Unavailable,
}

static VK_LOADER: Mutex<VkLoaderState> = Mutex::new(VkLoaderState::Unloaded);
static VK_BRIDGE: Mutex<Option<VkBridgeState>> = Mutex::new(None);

fn with_bridge<R>(f: impl FnOnce(&mut VkBridgeState) -> R) -> R {
    let mut g = VK_BRIDGE.lock().unwrap();
    let st = g.get_or_insert_with(|| VkBridgeState {
        surf_to_hwnd: HashMap::new(),
        inst_surface_caps: HashMap::new(),
        inst_destroy_surf: HashMap::new(),
        inst_create_headless: HashMap::new(),
        phys_to_inst: HashMap::new(),
        devices: HashMap::new(),
        swapchains: HashMap::new(),
    });
    f(st)
}

fn sym<T: Copy>(h: *mut c_void, name: &[u8]) -> Option<T> {
    let p = unsafe { dlsym(h, name.as_ptr() as *const c_char) };
    if p.is_null() {
        None
    } else {
        Some(unsafe { core::mem::transmute_copy(&p) })
    }
}

fn dev_sym<T: Copy>(get_dev: SysVkGetDeviceProcAddr, dev: *mut c_void, name: &[u8]) -> Option<T> {
    let p = unsafe { get_dev(dev, name.as_ptr() as *const c_char) };
    if p.is_null() {
        None
    } else {
        Some(unsafe { core::mem::transmute_copy(&p) })
    }
}

fn inst_sym<T: Copy>(
    get_inst: SysVkGetInstanceProcAddr,
    inst: *mut c_void,
    name: &[u8],
) -> Option<T> {
    let p = unsafe { get_inst(inst, name.as_ptr() as *const c_char) };
    if p.is_null() {
        None
    } else {
        Some(unsafe { core::mem::transmute_copy(&p) })
    }
}

fn try_load_vulkan() -> Option<LinuxVulkan> {
    let h = unsafe { dlopen(c"libvulkan.so.1".as_ptr(), RTLD_LAZY) };
    if h.is_null() {
        return None;
    }
    Some(LinuxVulkan {
        lib_handle: h,
        get_inst_proc: sym(h, b"vkGetInstanceProcAddr\0")?,
        get_dev_proc: sym(h, b"vkGetDeviceProcAddr\0")?,
        enum_inst_ver: sym(h, b"vkEnumerateInstanceVersion\0"),
        enum_inst_ext: sym(h, b"vkEnumerateInstanceExtensionProperties\0"),
        create_instance: sym(h, b"vkCreateInstance\0")?,
        destroy_instance: sym(h, b"vkDestroyInstance\0")?,
        enum_phys_devs: sym(h, b"vkEnumeratePhysicalDevices\0")?,
        get_phys_dev_props: sym(h, b"vkGetPhysicalDeviceProperties\0")?,
        get_phys_dev_mem_props: sym(h, b"vkGetPhysicalDeviceMemoryProperties\0"),
        get_phys_dev_qfam: sym(h, b"vkGetPhysicalDeviceQueueFamilyProperties\0")?,
        create_device: sym(h, b"vkCreateDevice\0")?,
        destroy_device: sym(h, b"vkDestroyDevice\0")?,
        get_device_queue: sym(h, b"vkGetDeviceQueue\0")?,
        device_wait_idle: sym(h, b"vkDeviceWaitIdle\0")?,
    })
}

fn with_vk<R>(f: impl FnOnce(&LinuxVulkan) -> R) -> Option<R> {
    let mut g = VK_LOADER.lock().ok()?;
    if matches!(*g, VkLoaderState::Unloaded) {
        *g = match try_load_vulkan() {
            Some(v) => VkLoaderState::Loaded(v),
            None => VkLoaderState::Unavailable,
        };
    }
    match &*g {
        VkLoaderState::Loaded(v) => Some(f(v)),
        _ => None,
    }
}

/* ---------------- Windows `vulkan-1.dll` `extern "win64"` Exports ---------------- */

unsafe extern "win64" fn win_vk_enum_instance_version(out_ver: *mut u32) -> i32 {
    let _g = SudGuard::enter();
    if out_ver.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    if let Some(rc) = with_vk(|v| {
        v.enum_inst_ver
            .map(|f| unsafe { f(out_ver) })
            .unwrap_or(VK_ERROR_INITIALIZATION_FAILED)
    }) && rc == VK_SUCCESS
    {
        return VK_SUCCESS;
    }
    unsafe { *out_ver = (1 << 22) | (3 << 12) };
    VK_SUCCESS
}

unsafe extern "win64" fn win_vk_enum_instance_ext(
    layer: *const c_char,
    count_ptr: *mut u32,
    props_ptr: *mut VkExtensionProps,
) -> i32 {
    let _g = SudGuard::enter();
    if count_ptr.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }

    if let Some(rc) = with_vk(|v| {
        if let Some(f) = v.enum_inst_ext {
            let r = unsafe { f(layer, count_ptr, props_ptr) };
            if (r == VK_SUCCESS || r == VK_INCOMPLETE) && !props_ptr.is_null() {
                let n = unsafe { *count_ptr } as usize;
                for i in 0..n {
                    let p = unsafe { &mut *props_ptr.add(i) };
                    let nm = unsafe { read_ansi_cstr(p.extension_name.as_ptr(), 256) };
                    if nm == "VK_EXT_headless_surface" || nm == "VK_KHR_wayland_surface" {
                        p.extension_name.fill(0);
                        let win_ext = b"VK_KHR_win32_surface";
                        p.extension_name[..win_ext.len()].copy_from_slice(win_ext);
                    }
                }
            }
            return Some(r);
        }
        None
    })
    .flatten()
        && (rc == VK_SUCCESS || rc == VK_INCOMPLETE)
        && unsafe { *count_ptr } > 0
    {
        return rc;
    }

    let exts = ["VK_KHR_surface", "VK_KHR_win32_surface"];
    if props_ptr.is_null() {
        unsafe { *count_ptr = exts.len() as u32 };
        return VK_SUCCESS;
    }
    let cap = (unsafe { *count_ptr } as usize).min(exts.len());
    for (i, name) in exts.iter().take(cap).enumerate() {
        let slot = unsafe { &mut *props_ptr.add(i) };
        slot.extension_name.fill(0);
        unsafe { write_ansi_cstr(slot.extension_name.as_mut_ptr(), 256, name) };
        slot.spec_version = 25;
    }
    unsafe { *count_ptr = cap as u32 };
    if cap < exts.len() {
        VK_INCOMPLETE
    } else {
        VK_SUCCESS
    }
}

unsafe extern "win64" fn win_vk_create_instance(
    ci: *const VkInstanceCreateInfo,
    alloc: *const c_void,
    out_inst: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if ci.is_null() || out_inst.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }

    let src = unsafe { &*ci };
    let mut translated_names: Vec<*const c_char> = Vec::new();
    let headless_ext = c"VK_EXT_headless_surface";
    if !src.pp_enabled_extension_names.is_null() {
        for i in 0..(src.enabled_extension_count as usize).min(64) {
            let p = unsafe { *src.pp_enabled_extension_names.add(i) };
            let name = unsafe { read_ansi_cstr(p as *const u8, 256) };
            if name == "VK_KHR_win32_surface" {
                translated_names.push(headless_ext.as_ptr());
            } else {
                translated_names.push(p);
            }
        }
    }
    let linux_ci = VkInstanceCreateInfo {
        s_type: src.s_type,
        _pad0: 0,
        p_next: src.p_next,
        flags: src.flags,
        _pad1: 0,
        p_application_info: src.p_application_info,
        enabled_layer_count: src.enabled_layer_count,
        _pad2: 0,
        pp_enabled_layer_names: src.pp_enabled_layer_names,
        enabled_extension_count: translated_names.len() as u32,
        _pad3: 0,
        pp_enabled_extension_names: if translated_names.is_empty() {
            ptr::null()
        } else {
            translated_names.as_ptr()
        },
    };

    if let Some(rc) = with_vk(|v| unsafe { (v.create_instance)(&linux_ci, alloc, out_inst) })
        && rc == VK_SUCCESS
        && !unsafe { *out_inst }.is_null()
    {
        let inst = unsafe { *out_inst };
        with_vk(|v| {
            let create_hl: Option<SysVkCreateHeadlessSurfaceEXT> =
                inst_sym(v.get_inst_proc, inst, b"vkCreateHeadlessSurfaceEXT\0");
            let destroy_s: Option<SysVkDestroySurfaceKHR> =
                inst_sym(v.get_inst_proc, inst, b"vkDestroySurfaceKHR\0");
            let surf_caps: Option<SysVkGetPhysDevSurfaceCapsKHR> = inst_sym(
                v.get_inst_proc,
                inst,
                b"vkGetPhysicalDeviceSurfaceCapabilitiesKHR\0",
            );
            with_bridge(|b| {
                if let Some(f) = create_hl {
                    b.inst_create_headless.insert(inst as usize, f);
                }
                if let Some(f) = destroy_s {
                    b.inst_destroy_surf.insert(inst as usize, f);
                }
                if let Some(f) = surf_caps {
                    b.inst_surface_caps.insert(inst as usize, f);
                }
            });
        });
        eprintln!(
            "[glassbone-vk] vkCreateInstance -> native Linux libvulkan.so.1 (inst={inst:?}, VK_EXT_headless_surface bridge)"
        );
        return VK_SUCCESS;
    }

    unsafe { *out_inst = VIRTUAL_INSTANCE as usize as *mut c_void };
    eprintln!("[glassbone-vk] vkCreateInstance -> Glassbone Virtual Vulkan 1.3 (no Linux ICD)");
    VK_SUCCESS
}

unsafe extern "win64" fn win_vk_destroy_instance(inst: *mut c_void, alloc: *const c_void) {
    let _g = SudGuard::enter();
    if inst.is_null() || (inst as u64) == VIRTUAL_INSTANCE {
        return;
    }
    let _ = with_vk(|v| unsafe { (v.destroy_instance)(inst, alloc) });
}

unsafe extern "win64" fn win_vk_enum_phys_devs(
    inst: *mut c_void,
    count_ptr: *mut u32,
    devs_ptr: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if count_ptr.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    if (inst as u64) != VIRTUAL_INSTANCE
        && let Some(rc) = with_vk(|v| unsafe { (v.enum_phys_devs)(inst, count_ptr, devs_ptr) })
        && (rc == VK_SUCCESS || rc == VK_INCOMPLETE)
    {
        if !devs_ptr.is_null() {
            let n = unsafe { *count_ptr } as usize;
            with_bridge(|b| {
                for i in 0..n {
                    let pd = unsafe { *devs_ptr.add(i) };
                    if !pd.is_null() {
                        b.phys_to_inst.insert(pd as usize, inst as usize);
                    }
                }
            });
        }
        return rc;
    }
    if devs_ptr.is_null() {
        unsafe { *count_ptr = 1 };
        return VK_SUCCESS;
    }
    if unsafe { *count_ptr } >= 1 {
        unsafe {
            *devs_ptr = VIRTUAL_PHYS_DEV as usize as *mut c_void;
            *count_ptr = 1;
        }
        VK_SUCCESS
    } else {
        VK_INCOMPLETE
    }
}

unsafe extern "win64" fn win_vk_get_phys_dev_props(dev: *mut c_void, out: *mut u8) {
    let _g = SudGuard::enter();
    if out.is_null() {
        return;
    }
    if (dev as u64) != VIRTUAL_PHYS_DEV {
        let _ = with_vk(|v| unsafe { (v.get_phys_dev_props)(dev, out) });
        return;
    }
    unsafe {
        ptr::write_bytes(out, 0, 824);
        let api_ver: u32 = (1 << 22) | (3 << 12);
        let drv_ver: u32 = 1;
        let vendor_id: u32 = 0x1AF4;
        let device_id: u32 = 0x1050;
        let device_type: u32 = 2;
        ptr::copy_nonoverlapping(api_ver.to_le_bytes().as_ptr(), out, 4);
        ptr::copy_nonoverlapping(drv_ver.to_le_bytes().as_ptr(), out.add(4), 4);
        ptr::copy_nonoverlapping(vendor_id.to_le_bytes().as_ptr(), out.add(8), 4);
        ptr::copy_nonoverlapping(device_id.to_le_bytes().as_ptr(), out.add(12), 4);
        ptr::copy_nonoverlapping(device_type.to_le_bytes().as_ptr(), out.add(16), 4);
        write_ansi_cstr(
            out.add(20),
            256,
            "Glassbone Vulkan 1.3 Bridge (Wayland / Linux DRM)",
        );
    }
}

unsafe extern "win64" fn win_vk_get_phys_dev_qfam(
    dev: *mut c_void,
    count_ptr: *mut u32,
    out: *mut u8,
) {
    let _g = SudGuard::enter();
    if count_ptr.is_null() {
        return;
    }
    if (dev as u64) != VIRTUAL_PHYS_DEV {
        let _ = with_vk(|v| unsafe { (v.get_phys_dev_qfam)(dev, count_ptr, out) });
        return;
    }
    if out.is_null() {
        unsafe { *count_ptr = 1 };
        return;
    }
    if unsafe { *count_ptr } >= 1 {
        unsafe {
            ptr::write_bytes(out, 0, 24);
            ptr::copy_nonoverlapping(7u32.to_le_bytes().as_ptr(), out, 4);
            ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), out.add(4), 4);
            *count_ptr = 1;
        }
    }
}

unsafe extern "win64" fn win_vk_create_win32_surface(
    inst: *mut c_void,
    ci: *const VkWin32SurfaceCreateInfoKHR,
    alloc: *const c_void,
    out_surf: *mut u64,
) -> i32 {
    let _g = SudGuard::enter();
    if out_surf.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let hwnd = if !ci.is_null() {
        unsafe { (*ci).hwnd as usize }
    } else {
        0
    };
    if (inst as u64) != VIRTUAL_INSTANCE {
        let create_hl = with_bridge(|b| b.inst_create_headless.get(&(inst as usize)).copied());
        if let Some(f) = create_hl {
            let hl_ci = VkHeadlessSurfaceCreateInfoEXT {
                s_type: VK_STRUCTURE_TYPE_HEADLESS_SURFACE_CREATE_INFO_EXT,
                _pad0: 0,
                p_next: ptr::null(),
                flags: 0,
                _pad1: 0,
            };
            let rc = unsafe { f(inst, &hl_ci, alloc, out_surf) };
            if rc == VK_SUCCESS {
                let surf = unsafe { *out_surf };
                with_bridge(|b| {
                    b.surf_to_hwnd.insert(surf, hwnd);
                });
                eprintln!(
                    "[glassbone-vk] vkCreateWin32SurfaceKHR(HWND=0x{hwnd:x}) -> headless surface 0x{surf:x}"
                );
            }
            return rc;
        }
    }
    unsafe { *out_surf = VIRTUAL_SURFACE };
    VK_SUCCESS
}

unsafe extern "win64" fn win_vk_destroy_surface(
    inst: *mut c_void,
    surf: u64,
    alloc: *const c_void,
) {
    let _g = SudGuard::enter();
    if surf == 0 || surf == VIRTUAL_SURFACE {
        return;
    }
    let destroy_s = with_bridge(|b| {
        b.surf_to_hwnd.remove(&surf);
        b.inst_destroy_surf.get(&(inst as usize)).copied()
    });
    if let Some(f) = destroy_s {
        unsafe { f(inst, surf, alloc) };
    }
}

unsafe extern "win64" fn win_vk_get_phys_dev_surface_caps(
    phys: *mut c_void,
    surf: u64,
    out_caps: *mut u8,
) -> i32 {
    let _g = SudGuard::enter();
    if out_caps.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let (caps_fn, hwnd) = with_bridge(|b| {
        let inst = b.phys_to_inst.get(&(phys as usize)).copied().unwrap_or(0);
        let f = b.inst_surface_caps.get(&inst).copied();
        let h = b.surf_to_hwnd.get(&surf).copied().unwrap_or(0);
        (f, h)
    });
    let Some(f) = caps_fn else {
        return VK_ERROR_INITIALIZATION_FAILED;
    };
    let rc = unsafe { f(phys, surf, out_caps) };
    if rc == VK_SUCCESS {
        let (w, h) = get_hwnd_size(hwnd).unwrap_or((1280, 720));
        let cur_w = u32::from_le_bytes(unsafe { *(out_caps.add(16) as *const [u8; 4]) });
        let cur_h = u32::from_le_bytes(unsafe { *(out_caps.add(20) as *const [u8; 4]) });
        if cur_w == u32::MAX || cur_h == u32::MAX || cur_w == 0 || cur_h == 0 {
            unsafe {
                ptr::copy_nonoverlapping(w.to_le_bytes().as_ptr(), out_caps.add(16), 4);
                ptr::copy_nonoverlapping(h.to_le_bytes().as_ptr(), out_caps.add(20), 4);
            }
        }
    }
    rc
}

unsafe extern "win64" fn win_vk_create_device(
    phys: *mut c_void,
    ci: *const c_void,
    alloc: *const c_void,
    out_dev: *mut *mut c_void,
) -> i32 {
    let _g = SudGuard::enter();
    if out_dev.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    if (phys as u64) != VIRTUAL_PHYS_DEV
        && let Some(rc) = with_vk(|v| unsafe { (v.create_device)(phys, ci, alloc, out_dev) })
    {
        if rc == VK_SUCCESS && !unsafe { *out_dev }.is_null() {
            let dev = unsafe { *out_dev };
            let qfam = if !ci.is_null() {
                let p_qci = unsafe { *(ci as *const u8).add(24).cast::<*const u8>() };
                if !p_qci.is_null() {
                    unsafe { *(p_qci.add(20) as *const u32) }
                } else {
                    0
                }
            } else {
                0
            };
            with_vk(|v| {
                let g = v.get_dev_proc;
                let meta = DeviceMeta {
                    phys: phys as usize,
                    queue_family: qfam,
                    create_swapchain: dev_sym(g, dev, b"vkCreateSwapchainKHR\0"),
                    destroy_swapchain: dev_sym(g, dev, b"vkDestroySwapchainKHR\0"),
                    get_swapchain_images: dev_sym(g, dev, b"vkGetSwapchainImagesKHR\0"),
                    queue_present: dev_sym(g, dev, b"vkQueuePresentKHR\0"),
                    create_buffer: dev_sym(g, dev, b"vkCreateBuffer\0"),
                    destroy_buffer: dev_sym(g, dev, b"vkDestroyBuffer\0"),
                    get_buf_mem_reqs: dev_sym(g, dev, b"vkGetBufferMemoryRequirements\0"),
                    alloc_memory: dev_sym(g, dev, b"vkAllocateMemory\0"),
                    free_memory: dev_sym(g, dev, b"vkFreeMemory\0"),
                    bind_buf_mem: dev_sym(g, dev, b"vkBindBufferMemory\0"),
                    map_memory: dev_sym(g, dev, b"vkMapMemory\0"),
                    unmap_memory: dev_sym(g, dev, b"vkUnmapMemory\0"),
                    create_cmd_pool: dev_sym(g, dev, b"vkCreateCommandPool\0"),
                    destroy_cmd_pool: dev_sym(g, dev, b"vkDestroyCommandPool\0"),
                    alloc_cmd_bufs: dev_sym(g, dev, b"vkAllocateCommandBuffers\0"),
                    begin_cmd_buf: dev_sym(g, dev, b"vkBeginCommandBuffer\0"),
                    end_cmd_buf: dev_sym(g, dev, b"vkEndCommandBuffer\0"),
                    reset_cmd_buf: dev_sym(g, dev, b"vkResetCommandBuffer\0"),
                    cmd_barrier: dev_sym(g, dev, b"vkCmdPipelineBarrier\0"),
                    cmd_copy_img_to_buf: dev_sym(g, dev, b"vkCmdCopyImageToBuffer\0"),
                    create_fence: dev_sym(g, dev, b"vkCreateFence\0"),
                    destroy_fence: dev_sym(g, dev, b"vkDestroyFence\0"),
                    wait_fences: dev_sym(g, dev, b"vkWaitForFences\0"),
                    reset_fences: dev_sym(g, dev, b"vkResetFences\0"),
                    queue_submit: dev_sym(g, dev, b"vkQueueSubmit\0"),
                };
                if let Ok(mut ff) = FLOAT_FNS.lock() {
                    ff.0 = dev_sym(g, dev, b"vkCmdSetLineWidth\0");
                    ff.1 = dev_sym(g, dev, b"vkCmdSetDepthBias\0");
                    ff.2 = dev_sym(g, dev, b"vkCmdSetDepthBounds\0");
                }
                with_bridge(|b| {
                    b.devices.insert(dev as usize, meta);
                });
            });
        }
        return rc;
    }
    unsafe { *out_dev = VIRTUAL_DEVICE as usize as *mut c_void };
    VK_SUCCESS
}

unsafe extern "win64" fn win_vk_destroy_device(dev: *mut c_void, alloc: *const c_void) {
    let _g = SudGuard::enter();
    if dev.is_null() || (dev as u64) == VIRTUAL_DEVICE {
        return;
    }
    with_bridge(|b| {
        b.devices.remove(&(dev as usize));
    });
    let _ = with_vk(|v| unsafe { (v.destroy_device)(dev, alloc) });
}

unsafe extern "win64" fn win_vk_get_device_queue(
    dev: *mut c_void,
    fam: u32,
    idx: u32,
    out_q: *mut *mut c_void,
) {
    let _g = SudGuard::enter();
    if out_q.is_null() {
        return;
    }
    if (dev as u64) != VIRTUAL_DEVICE {
        let _ = with_vk(|v| unsafe { (v.get_device_queue)(dev, fam, idx, out_q) });
        return;
    }
    unsafe { *out_q = VIRTUAL_QUEUE as usize as *mut c_void };
}

extern "win64" fn win_vk_device_wait_idle(dev: *mut c_void) -> i32 {
    let _g = SudGuard::enter();
    if dev.is_null() || (dev as u64) == VIRTUAL_DEVICE {
        return VK_SUCCESS;
    }
    with_vk(|v| unsafe { (v.device_wait_idle)(dev) }).unwrap_or(VK_SUCCESS)
}

unsafe extern "win64" fn win_vk_create_swapchain(
    dev: *mut c_void,
    sci: *const VkSwapchainCreateInfoKHR,
    alloc: *const c_void,
    out_sc: *mut u64,
) -> i32 {
    let _g = SudGuard::enter();
    if sci.is_null() || out_sc.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let mut patched = unsafe { *sci };
    patched.image_usage |= VK_IMAGE_USAGE_TRANSFER_SRC_BIT;

    let (create_sc, get_imgs, hwnd, phys, qfam) = with_bridge(|b| {
        let m = b.devices.get(&(dev as usize));
        let hwnd = b.surf_to_hwnd.get(&patched.surface).copied().unwrap_or(0);
        (
            m.and_then(|d| d.create_swapchain),
            m.and_then(|d| d.get_swapchain_images),
            hwnd,
            m.map(|d| d.phys).unwrap_or(0),
            m.map(|d| d.queue_family).unwrap_or(0),
        )
    });
    let Some(create_sc) = create_sc else {
        return VK_ERROR_INITIALIZATION_FAILED;
    };
    let rc = unsafe { create_sc(dev, &patched, alloc, out_sc) };
    if rc != VK_SUCCESS {
        return rc;
    }
    let sc = unsafe { *out_sc };

    let mut images = Vec::new();
    if let Some(get_imgs) = get_imgs {
        let mut cnt = 0u32;
        if unsafe { get_imgs(dev, sc, &mut cnt, ptr::null_mut()) } == VK_SUCCESS && cnt > 0 {
            images.resize(cnt as usize, 0u64);
            let _ = unsafe { get_imgs(dev, sc, &mut cnt, images.as_mut_ptr()) };
        }
    }

    let w = patched.image_width.max(1);
    let h = patched.image_height.max(1);
    let buf_bytes = (w as u64) * (h as u64) * 4;
    let mut staging_buf = 0u64;
    let mut staging_mem = 0u64;
    let mut staging_ptr = ptr::null_mut::<u32>();
    let mut cmd_pool = 0u64;
    let mut cmd_buf = ptr::null_mut::<c_void>();
    let mut fence = 0u64;

    let mem_props = with_vk(|v| {
        if let Some(f) = v.get_phys_dev_mem_props
            && phys != 0
        {
            let mut mp = unsafe { core::mem::zeroed::<VkPhysDevMemProps>() };
            unsafe { f(phys as *mut c_void, &mut mp) };
            return Some(mp);
        }
        None
    })
    .flatten();

    let (f_cbuf, f_breq, f_amem, f_bind, f_map, f_cpool, f_acmd, f_cfence) = with_bridge(|b| {
        let m = b.devices.get(&(dev as usize));
        (
            m.and_then(|d| d.create_buffer),
            m.and_then(|d| d.get_buf_mem_reqs),
            m.and_then(|d| d.alloc_memory),
            m.and_then(|d| d.bind_buf_mem),
            m.and_then(|d| d.map_memory),
            m.and_then(|d| d.create_cmd_pool),
            m.and_then(|d| d.alloc_cmd_bufs),
            m.and_then(|d| d.create_fence),
        )
    });

    if let (
        Some(f_cbuf),
        Some(f_breq),
        Some(f_amem),
        Some(f_bind),
        Some(f_map),
        Some(f_cpool),
        Some(f_acmd),
        Some(f_cfence),
    ) = (
        f_cbuf, f_breq, f_amem, f_bind, f_map, f_cpool, f_acmd, f_cfence,
    ) {
        let bci = VkBufferCreateInfo {
            s_type: VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO,
            _pad0: 0,
            p_next: ptr::null(),
            flags: 0,
            _pad1: 0,
            size: buf_bytes,
            usage: VK_BUFFER_USAGE_TRANSFER_DST_BIT,
            sharing_mode: 0,
            queue_family_index_count: 0,
            _pad2: 0,
            p_queue_family_indices: ptr::null(),
        };
        if unsafe { f_cbuf(dev, &bci, ptr::null(), &mut staging_buf) } == VK_SUCCESS {
            let mut reqs = VkMemoryRequirements {
                size: 0,
                alignment: 0,
                memory_type_bits: 0,
                _pad: 0,
            };
            unsafe { f_breq(dev, staging_buf, &mut reqs) };
            let mut mem_idx = 0u32;
            if let Some(mp) = &mem_props {
                let want =
                    VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT | VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
                for (i, mt) in mp
                    .memory_types
                    .iter()
                    .enumerate()
                    .take((mp.memory_type_count as usize).min(32))
                {
                    if (reqs.memory_type_bits & 1u32.wrapping_shl(i as u32)) != 0
                        && (mt.property_flags & want) == want
                    {
                        mem_idx = i as u32;
                        break;
                    }
                }
            }
            let mai = VkMemoryAllocateInfo {
                s_type: VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO,
                _pad0: 0,
                p_next: ptr::null(),
                allocation_size: reqs.size.max(buf_bytes),
                memory_type_index: mem_idx,
                _pad1: 0,
            };
            if unsafe { f_amem(dev, &mai, ptr::null(), &mut staging_mem) } == VK_SUCCESS
                && unsafe { f_bind(dev, staging_buf, staging_mem, 0) } == VK_SUCCESS
            {
                let mut mapped = ptr::null_mut();
                if unsafe { f_map(dev, staging_mem, 0, buf_bytes, 0, &mut mapped) } == VK_SUCCESS {
                    staging_ptr = mapped as *mut u32;
                }
            }
        }
        let cpci = VkCommandPoolCreateInfo {
            s_type: VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO,
            _pad0: 0,
            p_next: ptr::null(),
            flags: 2,
            queue_family_index: qfam,
        };
        if unsafe { f_cpool(dev, &cpci, ptr::null(), &mut cmd_pool) } == VK_SUCCESS {
            let cbai = VkCommandBufferAllocateInfo {
                s_type: VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO,
                _pad0: 0,
                p_next: ptr::null(),
                command_pool: cmd_pool,
                level: 0,
                command_buffer_count: 1,
            };
            let _ = unsafe { f_acmd(dev, &cbai, &mut cmd_buf) };
        }
        let fci = VkFenceCreateInfo {
            s_type: VK_STRUCTURE_TYPE_FENCE_CREATE_INFO,
            _pad0: 0,
            p_next: ptr::null(),
            flags: 0,
            _pad1: 0,
        };
        let _ = unsafe { f_cfence(dev, &fci, ptr::null(), &mut fence) };
    }

    eprintln!(
        "[glassbone-vk] vkCreateSwapchainKHR(HWND=0x{hwnd:x}, {w}x{h}, fmt={}, imgs={}, staging={:?}) -> 0x{sc:x}",
        patched.image_format,
        images.len(),
        staging_ptr
    );

    with_bridge(|b| {
        b.swapchains.insert(
            sc,
            SwapchainState {
                dev: dev as usize,
                hwnd,
                width: w,
                height: h,
                format: patched.image_format,
                images,
                staging_buf,
                staging_mem,
                staging_ptr,
                cmd_pool,
                cmd_buf,
                fence,
                frames_presented: 0,
            },
        );
    });
    VK_SUCCESS
}

unsafe extern "win64" fn win_vk_destroy_swapchain(dev: *mut c_void, sc: u64, alloc: *const c_void) {
    let _g = SudGuard::enter();
    let (destroy_sc, old, cleanup_fns) = with_bridge(|b| {
        let old = b.swapchains.remove(&sc);
        let m = b.devices.get(&(dev as usize));
        (
            m.and_then(|d| d.destroy_swapchain),
            old,
            (
                m.and_then(|d| d.unmap_memory),
                m.and_then(|d| d.destroy_buffer),
                m.and_then(|d| d.free_memory),
                m.and_then(|d| d.destroy_cmd_pool),
                m.and_then(|d| d.destroy_fence),
            ),
        )
    });
    if let Some(s) = old {
        if !s.staging_ptr.is_null()
            && let Some(f) = cleanup_fns.0
        {
            unsafe { f(dev, s.staging_mem) };
        }
        if s.staging_buf != 0
            && let Some(f) = cleanup_fns.1
        {
            unsafe { f(dev, s.staging_buf, ptr::null()) };
        }
        if s.staging_mem != 0
            && let Some(f) = cleanup_fns.2
        {
            unsafe { f(dev, s.staging_mem, ptr::null()) };
        }
        if s.cmd_pool != 0
            && let Some(f) = cleanup_fns.3
        {
            unsafe { f(dev, s.cmd_pool, ptr::null()) };
        }
        if s.fence != 0
            && let Some(f) = cleanup_fns.4
        {
            unsafe { f(dev, s.fence, ptr::null()) };
        }
    }
    if let Some(f) = destroy_sc {
        unsafe { f(dev, sc, alloc) };
    }
}

unsafe extern "win64" fn win_vk_queue_present(
    queue: *mut c_void,
    pi: *const VkPresentInfoKHR,
) -> i32 {
    let _g = SudGuard::enter();
    if pi.is_null() {
        return VK_ERROR_INITIALIZATION_FAILED;
    }
    let pinfo = unsafe { &*pi };
    let count = pinfo.swapchain_count as usize;
    if count == 0 || pinfo.p_swapchains.is_null() || pinfo.p_image_indices.is_null() {
        return VK_SUCCESS;
    }

    let first_sc = unsafe { *pinfo.p_swapchains };
    let img_idx = unsafe { *pinfo.p_image_indices } as usize;

    let info = with_bridge(|b| {
        let sc_st = b.swapchains.get_mut(&first_sc)?;
        let img = *sc_st.images.get(img_idx)?;
        sc_st.frames_presented += 1;
        let frame_n = sc_st.frames_presented;
        let dev = sc_st.dev;
        let m = b.devices.get(&dev)?;
        Some((
            dev as *mut c_void,
            sc_st.hwnd,
            sc_st.width,
            sc_st.height,
            sc_st.format,
            img,
            sc_st.staging_buf,
            sc_st.staging_ptr,
            sc_st.cmd_buf,
            sc_st.fence,
            frame_n,
            m.reset_cmd_buf,
            m.begin_cmd_buf,
            m.end_cmd_buf,
            m.cmd_barrier,
            m.cmd_copy_img_to_buf,
            m.queue_submit,
            m.wait_fences,
            m.reset_fences,
            m.queue_present,
        ))
    });

    let Some((
        dev,
        hwnd,
        w,
        h,
        format,
        image,
        staging_buf,
        staging_ptr,
        cmd_buf,
        fence,
        frame_n,
        f_rcmd,
        f_bcmd,
        f_ecmd,
        f_bar,
        f_cpy,
        f_sub,
        f_wait,
        f_rfen,
        f_pres,
    )) = info
    else {
        return VK_SUCCESS;
    };

    let mut waited_sems = false;
    if !staging_ptr.is_null()
        && !cmd_buf.is_null()
        && fence != 0
        && let (
            Some(f_rcmd),
            Some(f_bcmd),
            Some(f_ecmd),
            Some(f_bar),
            Some(f_cpy),
            Some(f_sub),
            Some(f_wait),
            Some(f_rfen),
        ) = (f_rcmd, f_bcmd, f_ecmd, f_bar, f_cpy, f_sub, f_wait, f_rfen)
    {
        let _ = unsafe { f_rcmd(cmd_buf, 0) };
        let bi = VkCommandBufferBeginInfo {
            s_type: VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO,
            _pad0: 0,
            p_next: ptr::null(),
            flags: 1,
            _pad1: 0,
            p_inheritance_info: ptr::null(),
        };
        if unsafe { f_bcmd(cmd_buf, &bi) } == VK_SUCCESS {
            let to_src = VkImageMemoryBarrier {
                s_type: VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER,
                _pad0: 0,
                p_next: ptr::null(),
                src_access_mask: VK_ACCESS_MEMORY_READ_BIT,
                dst_access_mask: VK_ACCESS_TRANSFER_READ_BIT,
                old_layout: VK_IMAGE_LAYOUT_PRESENT_SRC_KHR,
                new_layout: VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                src_queue_family_index: VK_QUEUE_FAMILY_IGNORED,
                dst_queue_family_index: VK_QUEUE_FAMILY_IGNORED,
                image,
                subresource_range: VkImageSubresourceRange {
                    aspect_mask: 1,
                    base_mip_level: 0,
                    level_count: 1,
                    base_array_layer: 0,
                    layer_count: 1,
                },
                _pad1: 0,
            };
            unsafe {
                f_bar(
                    cmd_buf,
                    VK_PIPELINE_STAGE_ALL_COMMANDS_BIT,
                    VK_PIPELINE_STAGE_TRANSFER_BIT,
                    0,
                    0,
                    ptr::null(),
                    0,
                    ptr::null(),
                    1,
                    &to_src,
                );
            }
            let region = VkBufferImageCopy {
                buffer_offset: 0,
                buffer_row_length: 0,
                buffer_image_height: 0,
                aspect_mask: 1,
                mip_level: 0,
                base_array_layer: 0,
                layer_count: 1,
                offset_x: 0,
                offset_y: 0,
                offset_z: 0,
                extent_w: w,
                extent_h: h,
                extent_d: 1,
            };
            unsafe {
                f_cpy(
                    cmd_buf,
                    image,
                    VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                    staging_buf,
                    1,
                    &region,
                );
            }
            let to_pres = VkImageMemoryBarrier {
                s_type: VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER,
                _pad0: 0,
                p_next: ptr::null(),
                src_access_mask: VK_ACCESS_TRANSFER_READ_BIT,
                dst_access_mask: VK_ACCESS_MEMORY_READ_BIT,
                old_layout: VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
                new_layout: VK_IMAGE_LAYOUT_PRESENT_SRC_KHR,
                src_queue_family_index: VK_QUEUE_FAMILY_IGNORED,
                dst_queue_family_index: VK_QUEUE_FAMILY_IGNORED,
                image,
                subresource_range: VkImageSubresourceRange {
                    aspect_mask: 1,
                    base_mip_level: 0,
                    level_count: 1,
                    base_array_layer: 0,
                    layer_count: 1,
                },
                _pad1: 0,
            };
            unsafe {
                f_bar(
                    cmd_buf,
                    VK_PIPELINE_STAGE_TRANSFER_BIT,
                    VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT,
                    0,
                    0,
                    ptr::null(),
                    0,
                    ptr::null(),
                    1,
                    &to_pres,
                );
                let _ = f_ecmd(cmd_buf);
            }
            let stages = [VK_PIPELINE_STAGE_TRANSFER_BIT; 8];
            let wcnt = (pinfo.wait_semaphore_count as usize).min(stages.len()) as u32;
            let submit = VkSubmitInfo {
                s_type: VK_STRUCTURE_TYPE_SUBMIT_INFO,
                _pad0: 0,
                p_next: ptr::null(),
                wait_semaphore_count: wcnt,
                _pad1: 0,
                p_wait_semaphores: if wcnt > 0 {
                    pinfo.p_wait_semaphores
                } else {
                    ptr::null()
                },
                p_wait_dst_stage_mask: if wcnt > 0 {
                    stages.as_ptr()
                } else {
                    ptr::null()
                },
                command_buffer_count: 1,
                _pad2: 0,
                p_command_buffers: &cmd_buf,
                signal_semaphore_count: 0,
                _pad3: 0,
                p_signal_semaphores: ptr::null(),
            };
            let sub_rc = unsafe { f_sub(queue, 1, &submit, fence) };
            if sub_rc == VK_SUCCESS {
                waited_sems = wcnt > 0;
                let _ = unsafe { f_wait(dev, 1, &fence, 1, u64::MAX) };
                let _ = unsafe { f_rfen(dev, 1, &fence) };

                let swap_rb = matches!(format, 37 | 43);
                let src = unsafe { core::slice::from_raw_parts(staging_ptr, (w * h) as usize) };
                let mut nonblack = 0usize;
                let mut sample = 0u32;
                with_window_dc(hwnd as *mut c_void, |_dc, dst, dw, dh| {
                    let cw = (w as usize).min(dw as usize);
                    let ch = (h as usize).min(dh as usize);
                    for y in 0..ch {
                        let s0 = y * (w as usize);
                        let d0 = y * (dw as usize);
                        if !swap_rb {
                            for x in 0..cw {
                                let px = src[s0 + x];
                                if (px & 0x00FF_FFFF) != 0 {
                                    nonblack += 1;
                                    if sample == 0 {
                                        sample = px;
                                    }
                                }
                                dst[d0 + x] = px | 0xFF00_0000;
                            }
                        } else {
                            for x in 0..cw {
                                let px = src[s0 + x];
                                if (px & 0x00FF_FFFF) != 0 {
                                    nonblack += 1;
                                    if sample == 0 {
                                        sample = px;
                                    }
                                }
                                let r = px & 0xFF;
                                let g = (px >> 8) & 0xFF;
                                let b = (px >> 16) & 0xFF;
                                dst[d0 + x] = 0xFF00_0000 | (r << 16) | (g << 8) | b;
                            }
                        }
                    }
                });
                present_hwnd_now(hwnd);
                if frame_n <= 5 || frame_n % 120 == 0 {
                    eprintln!(
                        "[glassbone-vk] vkQueuePresentKHR frame #{frame_n} ({w}x{h}, idx={img_idx}, nonblack={nonblack}, sample=0x{sample:08x}) -> HWND=0x{hwnd:x}",
                    );
                }
            } else if frame_n <= 5 {
                eprintln!("[glassbone-vk] readback QueueSubmit failed rc={sub_rc}");
            }
        }
    }

    if let Some(f_pres) = f_pres {
        if waited_sems {
            let no_wait = VkPresentInfoKHR {
                s_type: pinfo.s_type,
                _pad0: 0,
                p_next: pinfo.p_next,
                wait_semaphore_count: 0,
                _pad1: 0,
                p_wait_semaphores: ptr::null(),
                swapchain_count: pinfo.swapchain_count,
                _pad2: 0,
                p_swapchains: pinfo.p_swapchains,
                p_image_indices: pinfo.p_image_indices,
                p_results: pinfo.p_results,
            };
            return unsafe { f_pres(queue, &no_wait) };
        }
        return unsafe { f_pres(queue, pi) };
    }
    VK_SUCCESS
}

/* ---------------- Dynamic Proc-Addr Resolution ---------------- */

fn resolve_special_vk(name: &str) -> Option<*mut c_void> {
    let addr: usize = match name {
        "vkGetInstanceProcAddr" => win_vk_get_instance_proc_addr as *const () as usize,
        "vkGetDeviceProcAddr" => win_vk_get_device_proc_addr as *const () as usize,
        "vkEnumerateInstanceVersion" => win_vk_enum_instance_version as *const () as usize,
        "vkEnumerateInstanceExtensionProperties" => win_vk_enum_instance_ext as *const () as usize,
        "vkCreateInstance" => win_vk_create_instance as *const () as usize,
        "vkDestroyInstance" => win_vk_destroy_instance as *const () as usize,
        "vkEnumeratePhysicalDevices" => win_vk_enum_phys_devs as *const () as usize,
        "vkGetPhysicalDeviceProperties" => win_vk_get_phys_dev_props as *const () as usize,
        "vkGetPhysicalDeviceQueueFamilyProperties" => {
            win_vk_get_phys_dev_qfam as *const () as usize
        }
        "vkCreateDevice" => win_vk_create_device as *const () as usize,
        "vkDestroyDevice" => win_vk_destroy_device as *const () as usize,
        "vkGetDeviceQueue" => win_vk_get_device_queue as *const () as usize,
        "vkDeviceWaitIdle" => win_vk_device_wait_idle as *const () as usize,
        "vkCreateWin32SurfaceKHR" => win_vk_create_win32_surface as *const () as usize,
        "vkDestroySurfaceKHR" => win_vk_destroy_surface as *const () as usize,
        "vkGetPhysicalDeviceSurfaceCapabilitiesKHR" => {
            win_vk_get_phys_dev_surface_caps as *const () as usize
        }
        "vkCreateSwapchainKHR" => win_vk_create_swapchain as *const () as usize,
        "vkDestroySwapchainKHR" => win_vk_destroy_swapchain as *const () as usize,
        "vkQueuePresentKHR" => win_vk_queue_present as *const () as usize,
        "vkCmdSetLineWidth" => win_vk_cmd_set_line_width as *const () as usize,
        "vkCmdSetDepthBias" => win_vk_cmd_set_depth_bias as *const () as usize,
        "vkCmdSetDepthBounds" => win_vk_cmd_set_depth_bounds as *const () as usize,
        _ => return None,
    };
    Some(addr as *mut c_void)
}

unsafe extern "win64" fn win_vk_get_instance_proc_addr(
    inst: *mut c_void,
    name: *const u8,
) -> *mut c_void {
    let _g = SudGuard::enter();
    let s = unsafe { read_ansi_cstr(name, 256) };
    if let Some(special) = resolve_special_vk(&s) {
        return special;
    }
    if (inst as u64) == VIRTUAL_INSTANCE {
        return ptr::null_mut();
    }
    let Ok(cstr) = CString::new(s.as_str()) else {
        return ptr::null_mut();
    };
    let sys_ptr = with_vk(|v| {
        let p = unsafe { (v.get_inst_proc)(inst, cstr.as_ptr()) };
        if !p.is_null() {
            p
        } else {
            unsafe { dlsym(v.lib_handle, cstr.as_ptr()) }
        }
    })
    .unwrap_or(ptr::null_mut());
    wrap_sysv_fn(sys_ptr)
}

unsafe extern "win64" fn win_vk_get_device_proc_addr(
    dev: *mut c_void,
    name: *const u8,
) -> *mut c_void {
    let _g = SudGuard::enter();
    let s = unsafe { read_ansi_cstr(name, 256) };
    if let Some(special) = resolve_special_vk(&s) {
        return special;
    }
    if dev.is_null() || (dev as u64) == VIRTUAL_DEVICE {
        return ptr::null_mut();
    }
    let Ok(cstr) = CString::new(s.as_str()) else {
        return ptr::null_mut();
    };
    let sys_ptr = with_vk(|v| {
        let p = unsafe { (v.get_dev_proc)(dev, cstr.as_ptr()) };
        if !p.is_null() {
            p
        } else {
            unsafe { dlsym(v.lib_handle, cstr.as_ptr()) }
        }
    })
    .unwrap_or(ptr::null_mut());
    wrap_sysv_fn(sys_ptr)
}

pub fn resolve_vulkan_shim(dll: &str, sym: &str) -> Option<u64> {
    if !dll.eq_ignore_ascii_case("vulkan-1.dll") {
        return None;
    }
    if let Some(special) = resolve_special_vk(sym) {
        return Some(special as usize as u64);
    }
    let Ok(cstr) = CString::new(sym) else {
        return None;
    };
    let sys_ptr = with_vk(|v| unsafe { dlsym(v.lib_handle, cstr.as_ptr()) })?;
    let thunk = wrap_sysv_fn(sys_ptr);
    if thunk.is_null() {
        None
    } else {
        Some(thunk as usize as u64)
    }
}
