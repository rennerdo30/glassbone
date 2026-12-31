// SPDX-License-Identifier: GPL-2.0-only
//! Vulkan for Windows programs, on the Vulkan driver of Linux.
//!
//! In Windows a graphics driver brings a DLL for Vulkan, and `vulkan-1.dll`, the loader that Khronos makes for all of them, finds it
//! through the registry. This one is `glassbone_vk64.dll`. The file has no code; its three functions are here.
//!
//! - `host`: finds the driver of Linux and the graphics card.
//! - `bridge`: what goes to the driver as it is, which are nearly all functions.
//! - `surface`: pictures in windows of Windows; `screen`: how they get there.
//! - `program32`: the same for 32-bit programs, whose DLL is `glassbone_vk32.dll`; `layouts`: how their structures differ.
//! - here: what is different between the two systems.

mod bridge;
mod host;
#[rustfmt::skip]
mod layouts;
mod program32;
mod screen;
mod surface;

use crate::runtime::SudGuard;
use core::ffi::{CStr, c_char, c_void};
use core::ptr;
use core::sync::atomic::{AtomicUsize, Ordering};
use host::{InstanceInfo, host};

/// An instance, a graphics card, a device: something that the driver knows
type Handle = usize;
type ProcAddr = extern "C" fn(Handle, *const c_char) -> usize;

const VK_SUCCESS: i32 = 0;
const VK_INCOMPLETE: i32 = 5;
const VK_ERROR_INITIALIZATION_FAILED: i32 = -3;
const VK_ERROR_INCOMPATIBLE_DRIVER: i32 = -9;

/// The interface of the loader for Windows that this driver speaks
const INTERFACE: u32 = 5;

/// Showing pictures in windows is not the driver's business here: its windows are those of Linux. So nothing about them goes through,
/// and what Windows programs need for theirs is `OF_WINDOWS`.
const ABOUT_WINDOWS: [&str; 6] = [
    "surface",
    "swapchain",
    "display",
    "present",
    "full_screen_exclusive",
    "hdr_metadata",
];

/// What would call functions of Windows from inside of the driver. The loader offers `VK_EXT_debug_utils` and its predecessor by itself.
const CALLS_BACK: [&str; 3] = [
    "VK_EXT_debug_report",
    "VK_EXT_debug_utils",
    "VK_EXT_device_memory_report",
];

/// Extensions of the instance that are ours, with their versions
const OF_WINDOWS: [(&str, u32); 3] = [
    ("VK_KHR_surface", 25),
    ("VK_KHR_win32_surface", 6),
    ("VK_KHR_get_surface_capabilities2", 1),
];

/// The same for a device
const OF_WINDOWS_FOR_DEVICES: [(&str, u32); 2] =
    [(SWAPCHAIN, 70), ("VK_KHR_swapchain_mutable_format", 1)];
const SWAPCHAIN: &str = "VK_KHR_swapchain";

fn is_of_the_driver(extension: &str) -> bool {
    !CALLS_BACK.contains(&extension) && !ABOUT_WINDOWS.iter().any(|word| extension.contains(word))
}

/// VkExtensionProperties
#[repr(C)]
#[derive(Clone, Copy)]
struct Extension {
    name: [u8; 256],
    version: u32,
}

impl Extension {
    fn new(text: &str, version: u32) -> Self {
        let mut name = [0; 256];
        name[..text.len()].copy_from_slice(text.as_bytes());
        Self { name, version }
    }

    fn name(&self) -> &[u8] {
        let end = self.name.iter().position(|&b| b == 0);
        &self.name[..end.unwrap_or(self.name.len())]
    }
}

/// Gives a list the way Vulkan does: first how many there are, then as many as there is room for.
///
/// # Safety
/// `out` is null or has room for `count` entries.
unsafe fn give_list<T: Copy>(list: &[T], count: *mut u32, out: *mut T) -> i32 {
    if out.is_null() {
        unsafe { *count = list.len() as u32 };
        return VK_SUCCESS;
    }
    let given = list.len().min(unsafe { *count } as usize);
    unsafe {
        ptr::copy_nonoverlapping(list.as_ptr(), out, given);
        *count = given as u32;
    }
    if given < list.len() {
        VK_INCOMPLETE
    } else {
        VK_SUCCESS
    }
}

pub use program32::exports as exports32;

/// The addresses for the three exports of `glassbone_vk64.dll`, in the order of their names
pub fn exports() -> [usize; 3] {
    [
        get_instance_proc as *const () as usize,
        get_physical_device_proc as *const () as usize,
        negotiate as *const () as usize,
    ]
}

unsafe extern "win64" fn negotiate(version: *mut u32) -> i32 {
    let _linux = SudGuard::enter();
    if host().is_none() {
        return VK_ERROR_INCOMPATIBLE_DRIVER;
    }
    unsafe { *version = (*version).min(INTERFACE) };
    VK_SUCCESS
}

unsafe extern "win64" fn get_instance_proc(instance: Handle, name: *const c_char) -> usize {
    let _linux = SudGuard::enter();
    let (Some(host), false) = (host(), name.is_null()) else {
        return 0;
    };
    let name = unsafe { CStr::from_ptr(name) };
    if name == c"vkCloseFileGLASSBONE" {
        return close_file as *const () as usize;
    }
    if let Some(ours) = name.to_str().ok().and_then(surface::function) {
        return ours;
    }
    let there = host.function(instance, name);
    find(name, there)
}

/// Vulkan gives and takes files of Linux for shared memory. A Windows program has no other way to close one.
unsafe extern "win64" fn close_file(file: i32) {
    let _linux = SudGuard::enter();
    close_linux_file(file);
}

fn close_linux_file(file: i32) {
    unsafe extern "C" {
        fn close(file: i32) -> i32;
    }
    unsafe { close(file) };
}

unsafe extern "win64" fn get_physical_device_proc(instance: Handle, name: *const c_char) -> usize {
    let _linux = SudGuard::enter();
    let (Some(host), false) = (host(), name.is_null()) else {
        return 0;
    };
    let name = unsafe { CStr::from_ptr(name) };
    if name.to_bytes().starts_with(b"vkGetPhysicalDevice")
        && let Some(ours) = name.to_str().ok().and_then(surface::function)
    {
        return ours;
    }
    let there = host.physical_device_function(instance, name);
    if there == 0 { 0 } else { find(name, there) }
}

unsafe extern "win64" fn get_device_proc(device: Handle, name: *const c_char) -> usize {
    let _linux = SudGuard::enter();
    let Some(find_there) = host().and_then(|host| {
        // The driver's own function, which knows the device
        unsafe {
            host.typed::<ProcAddr>(DEVICE_OWNER.load(Ordering::Acquire), c"vkGetDeviceProcAddr")
        }
    }) else {
        return 0;
    };
    let there = find_there(device, name);
    let name = unsafe { CStr::from_ptr(name) };
    if let Some(ours) = name.to_str().ok().and_then(surface::function_of_devices) {
        // Programs look whether these are there to learn whether they may use them.
        return if surface::is_known(device) { ours } else { 0 };
    }
    find(name, there)
}

/// Any instance: drivers give functions of devices only for one.
static DEVICE_OWNER: AtomicUsize = AtomicUsize::new(0);

/// What a Windows program calls for `name`, which is at `there` in the driver, or 0
fn find(name: &CStr, there: usize) -> usize {
    if there == 0 {
        return 0;
    }
    let Ok(name) = name.to_str() else {
        return 0;
    };
    match name {
        "vkGetInstanceProcAddr" => get_instance_proc as *const () as usize,
        "vkGetDeviceProcAddr" => get_device_proc as *const () as usize,
        "vkEnumerateInstanceExtensionProperties" => instance_extensions as *const () as usize,
        "vkEnumerateDeviceExtensionProperties" => device_extensions as *const () as usize,
        "vkCreateInstance" => create_instance as *const () as usize,
        "vkCreateDevice" => create_device as *const () as usize,
        "vkDestroyDevice" => destroy_device as *const () as usize,
        "vkEnumeratePhysicalDevices" => cards as *const () as usize,
        "vkEnumeratePhysicalDeviceGroups" | "vkEnumeratePhysicalDeviceGroupsKHR" => {
            card_groups as *const () as usize
        }
        _ => bridge::for_windows(there, name),
    }
}

/// The extensions that `ask` gives
fn all_extensions(ask: impl Fn(*mut u32, *mut Extension) -> i32) -> Vec<Extension> {
    let mut count = 0;
    ask(&mut count, ptr::null_mut());
    let nothing = Extension {
        name: [0; 256],
        version: 0,
    };
    let mut list = vec![nothing; count as usize];
    ask(&mut count, list.as_mut_ptr());
    list.truncate(count as usize);
    list
}

/// Those that a Windows program may use as they are
fn extensions(ask: impl Fn(*mut u32, *mut Extension) -> i32) -> Vec<Extension> {
    let mut list = all_extensions(ask);
    let is_offered =
        |name: &str| is_of_the_driver(name) && !(program32::active() && program32::left_out(name));
    list.retain(|extension| core::str::from_utf8(extension.name()).is_ok_and(is_offered));
    list
}

/// Asks for an extension that the program did not name, if the driver has it.
fn add_name(wanted: &mut Vec<*const c_char>, name: &'static CStr, there: &[Extension]) {
    let is_there = there
        .iter()
        .any(|extension| extension.name() == name.to_bytes());
    let is_wanted = wanted
        .iter()
        .any(|&one| unsafe { CStr::from_ptr(one) } == name);
    if is_there && !is_wanted {
        wanted.push(name.as_ptr());
    }
}

unsafe extern "win64" fn instance_extensions(
    layer: *const c_char,
    count: *mut u32,
    out: *mut Extension,
) -> i32 {
    type Ask = extern "C" fn(*const c_char, *mut u32, *mut Extension) -> i32;
    let _linux = SudGuard::enter();
    let ask = host().and_then(|host| unsafe {
        host.typed::<Ask>(0, c"vkEnumerateInstanceExtensionProperties")
    });
    let (Some(ask), true) = (ask, layer.is_null()) else {
        return unsafe { give_list(&[], count, out) };
    };
    let mut list = extensions(|count, out| ask(ptr::null(), count, out));
    list.extend(OF_WINDOWS.map(|(name, version)| Extension::new(name, version)));
    unsafe { give_list(&list, count, out) }
}

unsafe extern "win64" fn device_extensions(
    card: Handle,
    layer: *const c_char,
    count: *mut u32,
    out: *mut Extension,
) -> i32 {
    type Ask = extern "C" fn(Handle, *const c_char, *mut u32, *mut Extension) -> i32;
    let _linux = SudGuard::enter();
    let ask = host().and_then(|host| unsafe {
        host.typed::<Ask>(
            DEVICE_OWNER.load(Ordering::Acquire),
            c"vkEnumerateDeviceExtensionProperties",
        )
    });
    let (Some(ask), true) = (ask, layer.is_null()) else {
        return unsafe { give_list(&[], count, out) };
    };
    let mut list = extensions(|count, out| ask(card, ptr::null(), count, out));
    list.extend(OF_WINDOWS_FOR_DEVICES.map(|(name, version)| Extension::new(name, version)));
    unsafe { give_list(&list, count, out) }
}

unsafe extern "win64" fn create_instance(
    info: *const InstanceInfo,
    _callbacks: *const c_void,
    instance: *mut Handle,
) -> i32 {
    type Create = extern "C" fn(*const InstanceInfo, *const c_void, *mut Handle) -> i32;
    let _linux = SudGuard::enter();
    let Some(create) =
        host().and_then(|host| unsafe { host.typed::<Create>(0, c"vkCreateInstance") })
    else {
        return VK_ERROR_INITIALIZATION_FAILED;
    };
    let mut info = unsafe { info.read() };
    // Behind it are only wishes for the loader and functions for messages.
    info.next = ptr::null();
    let mut wanted = unsafe { names(info.extensions, info.extension_count, &OF_WINDOWS) };
    type Ask = extern "C" fn(*const c_char, *mut u32, *mut Extension) -> i32;
    let ask = host().and_then(|host| unsafe {
        host.typed::<Ask>(0, c"vkEnumerateInstanceExtensionProperties")
    });
    if let Some(ask) = ask {
        // The driver's swapchains need it, see `create_device`.
        let there = all_extensions(|count, out| ask(ptr::null(), count, out));
        add_name(&mut wanted, c"VK_KHR_surface", &there);
    }
    info.extensions = wanted.as_ptr();
    info.extension_count = wanted.len() as u32;
    let result = create(&info, ptr::null(), instance);
    if result == VK_SUCCESS {
        DEVICE_OWNER.store(unsafe { *instance }, Ordering::Release);
    }
    result
}

/// The names of a list without those that are ours
unsafe fn names(list: *const *const c_char, count: u32, own: &[(&str, u32)]) -> Vec<*const c_char> {
    if list.is_null() {
        return Vec::new();
    }
    let list = unsafe { core::slice::from_raw_parts(list, count as usize) };
    let is_own = |name: *const c_char| {
        let name = unsafe { CStr::from_ptr(name) }.to_bytes();
        own.iter().any(|(own, _)| own.as_bytes() == name)
    };
    list.iter().copied().filter(|&name| !is_own(name)).collect()
}

/// VkDeviceCreateInfo
#[repr(C)]
struct DeviceInfo {
    kind: u32,
    next: *const c_void,
    flags: u32,
    queue_count: u32,
    queues: *const surface::QueuesInfo,
    layer_count: u32,
    layers: *const *const c_char,
    extension_count: u32,
    extensions: *const *const c_char,
    features: *const c_void,
}

unsafe extern "win64" fn create_device(
    card: Handle,
    info: *const DeviceInfo,
    _callbacks: *const c_void,
    device: *mut Handle,
) -> i32 {
    type Create = extern "C" fn(Handle, *const DeviceInfo, *const c_void, *mut Handle) -> i32;
    let _linux = SudGuard::enter();
    let instance = DEVICE_OWNER.load(Ordering::Acquire);
    let Some(create) =
        host().and_then(|host| unsafe { host.typed::<Create>(instance, c"vkCreateDevice") })
    else {
        return VK_ERROR_INITIALIZATION_FAILED;
    };
    let mut info = unsafe { info.read() };
    let asked = unsafe { names(info.extensions, info.extension_count, &[]) };
    let is_swapchain = |name: &&*const c_char| {
        unsafe { CStr::from_ptr(**name) }.to_bytes() == SWAPCHAIN.as_bytes()
    };
    let shows = asked.iter().any(|name| is_swapchain(&name));
    let mut wanted = unsafe {
        names(
            info.extensions,
            info.extension_count,
            &OF_WINDOWS_FOR_DEVICES,
        )
    };
    type Ask = extern "C" fn(Handle, *const c_char, *mut u32, *mut Extension) -> i32;
    let ask = host().and_then(|host| unsafe {
        host.typed::<Ask>(instance, c"vkEnumerateDeviceExtensionProperties")
    });
    if let (Some(ask), true) = (ask, shows) {
        let there = all_extensions(|count, out| ask(card, ptr::null(), count, out));
        for name in surface::NEEDED {
            add_name(&mut wanted, name, &there);
        }
        // Not for its functions: with it the driver knows the layout that an image has while it is shown.
        add_name(&mut wanted, c"VK_KHR_swapchain", &there);
    }
    info.extensions = wanted.as_ptr();
    info.extension_count = wanted.len() as u32;
    let result = create(card, &info, ptr::null(), device);
    if result == VK_SUCCESS && shows && !info.queues.is_null() {
        let (queues, count) = (info.queues, info.queue_count as usize);
        unsafe {
            surface::add_device(card, *device, core::slice::from_raw_parts(queues, count));
        }
    }
    result
}

unsafe extern "win64" fn destroy_device(device: Handle, _callbacks: *const c_void) {
    type Destroy = extern "C" fn(Handle, *const c_void);
    let _linux = SudGuard::enter();
    let instance = DEVICE_OWNER.load(Ordering::Acquire);
    surface::remove_device(device);
    let destroy =
        host().and_then(|host| unsafe { host.typed::<Destroy>(instance, c"vkDestroyDevice") });
    if let Some(destroy) = destroy {
        destroy(device, ptr::null());
    }
}

unsafe extern "win64" fn cards(instance: Handle, count: *mut u32, out: *mut Handle) -> i32 {
    let _linux = SudGuard::enter();
    let card = host().and_then(|host| host.card(instance));
    let list: Vec<_> = card.into_iter().map(|(card, _)| card).collect();
    unsafe { give_list(&list, count, out) }
}

/// VkPhysicalDeviceGroupProperties
#[repr(C)]
struct Group {
    kind: u32,
    next: *mut c_void,
    count: u32,
    cards: [Handle; 32],
    one_memory: u32,
}

unsafe extern "win64" fn card_groups(instance: Handle, count: *mut u32, out: *mut Group) -> i32 {
    let _linux = SudGuard::enter();
    let Some((card, _)) = host().and_then(|host| host.card(instance)) else {
        unsafe { *count = 0 };
        return VK_SUCCESS;
    };
    unsafe {
        if !out.is_null() {
            if *count == 0 {
                return VK_INCOMPLETE;
            }
            (*out).count = 1;
            (*out).cards = [0; 32];
            (*out).cards[0] = card;
            (*out).one_memory = 0;
        }
        *count = 1;
    }
    VK_SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_come_with_their_length() {
        let list = [7u32, 8, 9];
        let mut count = 0;
        let mut out = [0u32; 3];
        unsafe {
            assert_eq!(give_list(&list, &mut count, ptr::null_mut()), VK_SUCCESS);
            assert_eq!(count, 3);
            count = 2;
            assert_eq!(
                give_list(&list, &mut count, out.as_mut_ptr()),
                VK_INCOMPLETE
            );
            assert_eq!((count, out), (2, [7, 8, 0]));
            count = 5;
            let mut out = [0u32; 5];
            assert_eq!(give_list(&list, &mut count, out.as_mut_ptr()), VK_SUCCESS);
            assert_eq!(count, 3);
        }
    }

    #[test]
    fn windows_are_not_the_business_of_the_driver() {
        for name in [
            "VK_KHR_wayland_surface",
            "VK_KHR_swapchain",
            "VK_KHR_present_id",
            "VK_EXT_debug_utils",
            "VK_EXT_display_control",
        ] {
            assert!(!is_of_the_driver(name), "{name}");
        }
        for name in ["VK_KHR_external_memory_fd", "VK_EXT_mesh_shader"] {
            assert!(is_of_the_driver(name), "{name}");
        }
        let own = Extension::new("VK_KHR_surface", 25);
        assert_eq!(own.name(), b"VK_KHR_surface");
    }

    #[test]
    fn structures_have_the_sizes_of_vulkan() {
        assert_eq!(size_of::<InstanceInfo>(), 64);
        assert_eq!(size_of::<DeviceInfo>(), 72);
        assert_eq!(size_of::<Group>(), 288);
        assert_eq!(size_of::<Extension>(), 260);
    }
}
