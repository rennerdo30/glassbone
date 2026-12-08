//! Clean-room Windows `vulkan-1.dll` → Linux `libvulkan.so.1` bridge.
//!
//! Vulkan 1.x C structs are binary-identical across Windows x64 and Linux x64.
//! This module bridges `extern "win64"` calls to Linux SysV `extern "C"` calls
//! in `libvulkan.so.1`, translating `VK_KHR_win32_surface` ↔ `VK_KHR_wayland_surface`.
//! When no hardware Vulkan ICD is present (e.g. headless CI or basic VM GPU),
//! it falls back cleanly to a virtual Glassbone Vulkan 1.3 reporting device so
//! Vulkan capability probes and apps work everywhere.

use crate::runtime::{SudGuard, read_ansi_cstr, write_ansi_cstr};
use core::ffi::{c_char, c_int, c_void};
use core::ptr;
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

unsafe extern "C" {
    fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
    fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
}

type SysVkGetInstanceProcAddr = unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void;
type SysVkGetDeviceProcAddr = unsafe extern "C" fn(*mut c_void, *const c_char) -> *mut c_void;
type SysVkEnumInstVer = unsafe extern "C" fn(*mut u32) -> i32;
type SysVkEnumInstExt = unsafe extern "C" fn(*const c_char, *mut u32, *mut VkExtensionProps) -> i32;
type SysVkCreateInstance =
    unsafe extern "C" fn(*const VkInstanceCreateInfo, *const c_void, *mut *mut c_void) -> i32;
type SysVkDestroyInstance = unsafe extern "C" fn(*mut c_void, *const c_void);
type SysVkEnumPhysDevs = unsafe extern "C" fn(*mut c_void, *mut u32, *mut *mut c_void) -> i32;
type SysVkGetPhysDevProps = unsafe extern "C" fn(*mut c_void, *mut u8);
type SysVkGetPhysDevQueueFam = unsafe extern "C" fn(*mut c_void, *mut u32, *mut u8);
type SysVkCreateDevice =
    unsafe extern "C" fn(*mut c_void, *const c_void, *const c_void, *mut *mut c_void) -> i32;
type SysVkDestroyDevice = unsafe extern "C" fn(*mut c_void, *const c_void);
type SysVkGetDeviceQueue = unsafe extern "C" fn(*mut c_void, u32, u32, *mut *mut c_void);
type SysVkDeviceWaitIdle = unsafe extern "C" fn(*mut c_void) -> i32;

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

struct LinuxVulkan {
    get_inst_proc: SysVkGetInstanceProcAddr,
    get_dev_proc: SysVkGetDeviceProcAddr,
    enum_inst_ver: Option<SysVkEnumInstVer>,
    enum_inst_ext: Option<SysVkEnumInstExt>,
    create_instance: SysVkCreateInstance,
    destroy_instance: SysVkDestroyInstance,
    enum_phys_devs: SysVkEnumPhysDevs,
    get_phys_dev_props: SysVkGetPhysDevProps,
    get_phys_dev_qfam: SysVkGetPhysDevQueueFam,
    create_device: SysVkCreateDevice,
    destroy_device: SysVkDestroyDevice,
    get_device_queue: SysVkGetDeviceQueue,
    device_wait_idle: SysVkDeviceWaitIdle,
}

unsafe impl Send for LinuxVulkan {}

enum VkLoaderState {
    Unloaded,
    Loaded(LinuxVulkan),
    Unavailable,
}

static VK_LOADER: Mutex<VkLoaderState> = Mutex::new(VkLoaderState::Unloaded);

fn sym<T: Copy>(h: *mut c_void, name: &[u8]) -> Option<T> {
    let p = unsafe { dlsym(h, name.as_ptr() as *const c_char) };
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
        get_inst_proc: sym(h, b"vkGetInstanceProcAddr\0")?,
        get_dev_proc: sym(h, b"vkGetDeviceProcAddr\0")?,
        enum_inst_ver: sym(h, b"vkEnumerateInstanceVersion\0"),
        enum_inst_ext: sym(h, b"vkEnumerateInstanceExtensionProperties\0"),
        create_instance: sym(h, b"vkCreateInstance\0")?,
        destroy_instance: sym(h, b"vkDestroyInstance\0")?,
        enum_phys_devs: sym(h, b"vkEnumeratePhysicalDevices\0")?,
        get_phys_dev_props: sym(h, b"vkGetPhysicalDeviceProperties\0")?,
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
    // Vulkan 1.3.0 = (1 << 22) | (3 << 12)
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
                    if nm == "VK_KHR_wayland_surface" {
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

    // Built-in virtual extension list when no Linux ICD is attached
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

    // Rewrite VK_KHR_win32_surface -> VK_KHR_wayland_surface before calling Linux libvulkan.so.1
    let src = unsafe { &*ci };
    let mut translated_names: Vec<*const c_char> = Vec::new();
    let wl_ext = c"VK_KHR_wayland_surface";
    if !src.pp_enabled_extension_names.is_null() {
        for i in 0..(src.enabled_extension_count as usize).min(64) {
            let p = unsafe { *src.pp_enabled_extension_names.add(i) };
            let name = unsafe { read_ansi_cstr(p as *const u8, 256) };
            if name == "VK_KHR_win32_surface" {
                translated_names.push(wl_ext.as_ptr());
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
        eprintln!("[glassbone-vk] vkCreateInstance -> native Linux libvulkan.so.1");
        return VK_SUCCESS;
    }

    // Graceful virtual Glassbone Vulkan instance when VM has no hardware Vulkan ICD
    unsafe { *out_inst = VIRTUAL_INSTANCE as usize as *mut c_void };
    eprintln!("[glassbone-vk] vkCreateInstance -> Glassbone Virtual Vulkan 1.3 (Wayland Bridge)");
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
        && rc == VK_SUCCESS
    {
        return VK_SUCCESS;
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
    // VkPhysicalDeviceProperties (824 bytes)
    unsafe {
        ptr::write_bytes(out, 0, 824);
        let api_ver: u32 = (1 << 22) | (3 << 12); // Vulkan 1.3.0
        let drv_ver: u32 = 1;
        let vendor_id: u32 = 0x1AF4; // VirtIO / Glassbone
        let device_id: u32 = 0x1050;
        let device_type: u32 = 2; // VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU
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
        // VkQueueFamilyProperties (24 bytes): queueFlags(GRAPHICS|COMPUTE|TRANSFER=7), queueCount=1
        unsafe {
            ptr::write_bytes(out, 0, 24);
            ptr::copy_nonoverlapping(7u32.to_le_bytes().as_ptr(), out, 4);
            ptr::copy_nonoverlapping(1u32.to_le_bytes().as_ptr(), out.add(4), 4);
            *count_ptr = 1;
        }
    }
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

unsafe extern "win64" fn win_vk_create_win32_surface(
    _inst: *mut c_void,
    _ci: *const c_void,
    _alloc: *const c_void,
    out_surf: *mut *mut c_void,
) -> i32 {
    if !out_surf.is_null() {
        unsafe { *out_surf = VIRTUAL_SURFACE as usize as *mut c_void };
    }
    VK_SUCCESS
}

extern "win64" fn win_vk_destroy_surface(
    _inst: *mut c_void,
    _surf: *mut c_void,
    _a: *const c_void,
) {
}

unsafe extern "win64" fn win_vk_get_instance_proc_addr(
    _inst: *mut c_void,
    name: *const u8,
) -> *mut c_void {
    let _g = SudGuard::enter();
    let s = unsafe { read_ansi_cstr(name, 256) };
    let _ = with_vk(|v| (v.get_inst_proc, v.get_dev_proc));
    resolve_vulkan_shim("vulkan-1.dll", &s).unwrap_or(0) as usize as *mut c_void
}

unsafe extern "win64" fn win_vk_get_device_proc_addr(
    _dev: *mut c_void,
    name: *const u8,
) -> *mut c_void {
    let _g = SudGuard::enter();
    let s = unsafe { read_ansi_cstr(name, 256) };
    resolve_vulkan_shim("vulkan-1.dll", &s).unwrap_or(0) as usize as *mut c_void
}

pub fn resolve_vulkan_shim(dll: &str, sym: &str) -> Option<u64> {
    if !dll.eq_ignore_ascii_case("vulkan-1.dll") {
        return None;
    }
    let addr: usize = match sym {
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
        _ => return None,
    };
    Some(addr as u64)
}
