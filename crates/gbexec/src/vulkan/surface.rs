// SPDX-License-Identifier: GPL-2.0-only
//! Vulkan in windows of Windows: `VK_KHR_surface`, `VK_KHR_win32_surface` and `VK_KHR_swapchain`.
//!
//! The program draws into ordinary images of the Linux driver. When one is to be shown, its queue copies it into memory that the
//! kernel driver of Windows can read (the stage of the picture), and a thread of the swapchain shows that in the window as soon as
//! the copy is done. Only then the image is free again.

use super::bridge::wait_in_parts;
use super::host::{Host, host};
use super::screen::{self, Pixels, Screen, client_size, start_thread};
use super::{DEVICE_OWNER, Handle, VK_ERROR_INITIALIZATION_FAILED, VK_SUCCESS, give_list};
use crate::runtime::{REST, SudGuard, pause_point};
use core::ffi::{CStr, c_void};
use core::ptr;
use core::sync::atomic::Ordering;
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

const VK_NOT_READY: i32 = 1;
const VK_TIMEOUT: i32 = 2;
const VK_ERROR_OUT_OF_DEVICE_MEMORY: i32 = -2;
const VK_ERROR_SURFACE_LOST: i32 = -1_000_000_000;
const VK_ERROR_OUT_OF_DATE: i32 = -1_000_001_004;
const VK_ERROR_FORMAT_NOT_SUPPORTED: i32 = -11;

const IMMEDIATE: u32 = 0;
const MAILBOX: u32 = 1;
const FIFO: u32 = 2;
const FIFO_RELAXED: u32 = 3;
const PRESENT_MODES: [u32; 4] = [FIFO, IMMEDIATE, MAILBOX, FIFO_RELAXED];

/// The formats of pictures for windows with the order of their colours, the best first
const FORMATS: [(u32, Pixels); 5] = [
    (44, Pixels::Bgra8),   // B8G8R8A8_UNORM
    (50, Pixels::Bgra8),   // B8G8R8A8_SRGB
    (37, Pixels::Rgba8),   // R8G8B8A8_UNORM
    (43, Pixels::Rgba8),   // R8G8B8A8_SRGB
    (64, Pixels::Rgb10A2), // A2B10G10R10_UNORM_PACK32
];
const SRGB_NONLINEAR: u32 = 0;

const MIN_IMAGES: u32 = 2;
const MAX_IMAGES: u32 = 16;

/// Graphics and compute. Those can copy any image as a whole.
const QUEUES_THAT_SHOW: u32 = 1 | 2;

/// What a device has to have for a swapchain
pub const NEEDED: [&CStr; 4] = [
    c"VK_KHR_external_memory_fd",
    c"VK_EXT_external_memory_dma_buf",
    c"VK_KHR_external_semaphore_fd",
    c"VK_KHR_external_fence_fd",
];

macro_rules! functions {
    ($($field:ident $name:literal ($($argument:ty),*) $(-> $result:ty)?;)*) => {
        /// The functions of the Linux driver that are needed here
        struct Functions {
            $($field: extern "C" fn($($argument),*) $(-> $result)?,)*
        }

        impl Functions {
            fn find(host: &Host, instance: Handle) -> Option<Self> {
                Some(Self { $($field: unsafe { host.typed(instance, $name) }?,)* })
            }
        }
    };
}

type Callbacks = *const c_void;
const NONE: Callbacks = ptr::null();

functions! {
    memory_properties c"vkGetPhysicalDeviceMemoryProperties" (Handle, *mut [u32; 130]);
    get_queue c"vkGetDeviceQueue" (Handle, u32, u32, *mut Handle);
    get_queue2 c"vkGetDeviceQueue2" (Handle, *const QueueInfo2, *mut Handle);
    create_image c"vkCreateImage" (Handle, *const ImageInfo, Callbacks, *mut Handle) -> i32;
    destroy_image c"vkDestroyImage" (Handle, Handle, Callbacks);
    image_requirements c"vkGetImageMemoryRequirements" (Handle, Handle, *mut Requirements);
    bind_image c"vkBindImageMemory" (Handle, Handle, Handle, u64) -> i32;
    create_buffer c"vkCreateBuffer" (Handle, *const BufferInfo, Callbacks, *mut Handle) -> i32;
    destroy_buffer c"vkDestroyBuffer" (Handle, Handle, Callbacks);
    buffer_requirements c"vkGetBufferMemoryRequirements" (Handle, Handle, *mut Requirements);
    bind_buffer c"vkBindBufferMemory" (Handle, Handle, Handle, u64) -> i32;
    allocate c"vkAllocateMemory" (Handle, *const AllocateInfo, Callbacks, *mut Handle) -> i32;
    free c"vkFreeMemory" (Handle, Handle, Callbacks);
    memory_file c"vkGetMemoryFdKHR" (Handle, *const MemoryFileInfo, *mut i32) -> i32;
    create_pool c"vkCreateCommandPool" (Handle, *const PoolInfo, Callbacks, *mut Handle) -> i32;
    destroy_pool c"vkDestroyCommandPool" (Handle, Handle, Callbacks);
    allocate_commands c"vkAllocateCommandBuffers" (Handle, *const CommandsInfo, *mut Handle) -> i32;
    begin c"vkBeginCommandBuffer" (Handle, *const BeginInfo) -> i32;
    end c"vkEndCommandBuffer" (Handle) -> i32;
    barrier c"vkCmdPipelineBarrier" (Handle, u32, u32, u32, u32, *const c_void, u32, *const BufferBarrier, u32, *const ImageBarrier);
    copy_to_buffer c"vkCmdCopyImageToBuffer" (Handle, Handle, u32, Handle, u32, *const BufferImageCopy);
    submit c"vkQueueSubmit" (Handle, u32, *const SubmitInfo, Handle) -> i32;
    create_fence c"vkCreateFence" (Handle, *const FenceInfo, Callbacks, *mut Handle) -> i32;
    destroy_fence c"vkDestroyFence" (Handle, Handle, Callbacks);
    wait_for_fences c"vkWaitForFences" (Handle, u32, *const Handle, u32, u64) -> i32;
    reset_fences c"vkResetFences" (Handle, u32, *const Handle) -> i32;
    import_semaphore c"vkImportSemaphoreFdKHR" (Handle, *const ImportInfo) -> i32;
    import_fence c"vkImportFenceFdKHR" (Handle, *const ImportInfo) -> i32;
}

/// How nearly all structures of Vulkan begin
#[repr(C)]
#[derive(Clone, Copy)]
struct Head {
    kind: u32,
    next: *const c_void,
}

impl Head {
    fn new(kind: u32) -> Self {
        let next = ptr::null();
        Self { kind, next }
    }

    fn before<T>(kind: u32, next: &T) -> Self {
        let next = ptr::from_ref(next).cast();
        Self { kind, next }
    }
}

/// VkDeviceQueueCreateInfo
#[repr(C)]
pub struct QueuesInfo {
    head: Head,
    flags: u32,
    family: u32,
    count: u32,
    priorities: *const f32,
}

/// VkDeviceQueueInfo2
#[repr(C)]
struct QueueInfo2 {
    head: Head,
    flags: u32,
    family: u32,
    index: u32,
}

/// VkImageCreateInfo
#[repr(C)]
struct ImageInfo {
    head: Head,
    flags: u32,
    dimensions: u32,
    format: u32,
    extent: [u32; 3],
    levels: u32,
    layers: u32,
    samples: u32,
    tiling: u32,
    usage: u32,
    sharing: u32,
    family_count: u32,
    families: *const u32,
    layout: u32,
}

/// VkBufferCreateInfo
#[repr(C)]
struct BufferInfo {
    head: Head,
    flags: u32,
    size: u64,
    usage: u32,
    sharing: u32,
    family_count: u32,
    families: *const u32,
}

/// VkMemoryRequirements
#[repr(C)]
#[derive(Default)]
struct Requirements {
    size: u64,
    alignment: u64,
    kinds: u32,
}

/// VkMemoryAllocateInfo
#[repr(C)]
struct AllocateInfo {
    head: Head,
    size: u64,
    kind: u32,
}

/// VkMemoryDedicatedAllocateInfo
#[repr(C)]
struct DedicatedInfo {
    head: Head,
    image: Handle,
    buffer: Handle,
}

/// VkExternalMemoryBufferCreateInfo and VkExportMemoryAllocateInfo
#[repr(C)]
struct ExternalInfo {
    head: Head,
    kinds: u32,
}
const DMA_BUF: u32 = 0x200;

/// VkMemoryGetFdInfoKHR
#[repr(C)]
struct MemoryFileInfo {
    head: Head,
    memory: Handle,
    kind: u32,
}

/// VkCommandPoolCreateInfo
#[repr(C)]
struct PoolInfo {
    head: Head,
    flags: u32,
    family: u32,
}

/// VkCommandBufferAllocateInfo
#[repr(C)]
struct CommandsInfo {
    head: Head,
    pool: Handle,
    level: u32,
    count: u32,
}

/// VkCommandBufferBeginInfo
#[repr(C)]
struct BeginInfo {
    head: Head,
    flags: u32,
    inherited: *const c_void,
}

/// VkBufferMemoryBarrier
#[repr(C)]
struct BufferBarrier {
    head: Head,
    before: u32,
    after: u32,
    families: [u32; 2],
    buffer: Handle,
    offset: u64,
    size: u64,
}

/// VkImageMemoryBarrier
#[repr(C)]
struct ImageBarrier {
    head: Head,
    before: u32,
    after: u32,
    layout_before: u32,
    layout_after: u32,
    families: [u32; 2],
    image: Handle,
    /// Colours, the first level, the first layer
    part: [u32; 5],
}
const SAME_FAMILY: [u32; 2] = [u32::MAX; 2];
const FIRST_LAYER: [u32; 5] = [1, 0, 1, 0, 1];

/// VkBufferImageCopy
#[repr(C)]
struct BufferImageCopy {
    offset: u64,
    row_length: u32,
    height: u32,
    part: [u32; 4],
    start: [i32; 3],
    extent: [u32; 3],
}

/// VkSubmitInfo
#[repr(C)]
struct SubmitInfo {
    head: Head,
    wait_count: u32,
    waits: *const Handle,
    wait_stages: *const u32,
    command_count: u32,
    commands: *const Handle,
    signal_count: u32,
    signals: *const Handle,
}

/// VkFenceCreateInfo
#[repr(C)]
struct FenceInfo {
    head: Head,
    flags: u32,
}

/// VkImportSemaphoreFdInfoKHR and VkImportFenceFdInfoKHR
#[repr(C)]
struct ImportInfo {
    head: Head,
    object: Handle,
    flags: u32,
    kind: u32,
    file: i32,
}

/// VkSwapchainCreateInfoKHR
#[repr(C)]
struct SwapchainInfo {
    head: Head,
    flags: u32,
    surface: *const Surface,
    min_images: u32,
    format: u32,
    colors: u32,
    extent: [u32; 2],
    layers: u32,
    usage: u32,
    sharing: u32,
    family_count: u32,
    families: *const u32,
    transform: u32,
    alpha: u32,
    mode: u32,
    clipped: u32,
    old: *const Swapchain,
}
/// VK_SWAPCHAIN_CREATE_MUTABLE_FORMAT_BIT_KHR
const MUTABLE_FORMAT: u32 = 4;

/// VkAcquireNextImageInfoKHR
#[repr(C)]
struct AcquireInfo {
    head: Head,
    swapchain: *const Swapchain,
    timeout: u64,
    semaphore: Handle,
    fence: Handle,
    devices: u32,
}

/// VkPresentInfoKHR
#[repr(C)]
struct PresentInfo {
    head: Head,
    wait_count: u32,
    waits: *const Handle,
    count: u32,
    swapchains: *const *const Swapchain,
    images: *const u32,
    results: *mut i32,
}

/// VkWin32SurfaceCreateInfoKHR
#[repr(C)]
struct SurfaceInfo {
    head: Head,
    flags: u32,
    instance: usize,
    window: usize,
}

/// What a program knows as VkSurfaceKHR
struct Surface {
    window: usize,
}

/// VkSurfaceCapabilitiesKHR
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Capabilities {
    min_images: u32,
    max_images: u32,
    extent: [u32; 2],
    min_extent: [u32; 2],
    max_extent: [u32; 2],
    max_layers: u32,
    transforms: u32,
    transform: u32,
    alpha: u32,
    usage: u32,
}

/// VkSurfaceFormatKHR
#[repr(C)]
#[derive(Clone, Copy)]
struct Format {
    format: u32,
    colors: u32,
}

/// VkPhysicalDeviceSurfaceInfo2KHR
#[repr(C)]
struct SurfaceInfo2 {
    head: Head,
    surface: *const Surface,
}

/// VkSurfaceCapabilities2KHR and VkSurfaceFormat2KHR
#[repr(C)]
struct Answer2<T> {
    head: Head,
    value: T,
}

/// VkDeviceGroupPresentCapabilitiesKHR
#[repr(C)]
struct GroupCapabilities {
    head: Head,
    masks: [u32; 32],
    modes: u32,
}

/// Our functions of an instance or a graphics card
pub fn function(name: &str) -> Option<usize> {
    Some(match name {
        "vkCreateWin32SurfaceKHR" => create_surface as *const () as usize,
        "vkDestroySurfaceKHR" => destroy_surface as *const () as usize,
        "vkGetPhysicalDeviceSurfaceSupportKHR" => surface_support as *const () as usize,
        "vkGetPhysicalDeviceSurfaceCapabilitiesKHR" => capabilities as *const () as usize,
        "vkGetPhysicalDeviceSurfaceCapabilities2KHR" => capabilities2 as *const () as usize,
        "vkGetPhysicalDeviceSurfaceFormatsKHR" => formats as *const () as usize,
        "vkGetPhysicalDeviceSurfaceFormats2KHR" => formats2 as *const () as usize,
        "vkGetPhysicalDeviceSurfacePresentModesKHR" => present_modes as *const () as usize,
        "vkGetPhysicalDeviceWin32PresentationSupportKHR" => family_shows as *const () as usize,
        "vkGetPhysicalDevicePresentRectanglesKHR" => rectangles as *const () as usize,
        _ => return function_of_devices(name),
    })
}

/// Our functions of a device with a swapchain
pub fn function_of_devices(name: &str) -> Option<usize> {
    Some(match name {
        "vkCreateSwapchainKHR" => create_swapchain as *const () as usize,
        "vkDestroySwapchainKHR" => destroy_swapchain as *const () as usize,
        "vkGetSwapchainImagesKHR" => images as *const () as usize,
        "vkAcquireNextImageKHR" => acquire as *const () as usize,
        "vkAcquireNextImage2KHR" => acquire2 as *const () as usize,
        "vkQueuePresentKHR" => present as *const () as usize,
        "vkGetDeviceGroupPresentCapabilitiesKHR" => group_capabilities as *const () as usize,
        "vkGetDeviceGroupSurfacePresentModesKHR" => group_modes as *const () as usize,
        _ => return None,
    })
}

unsafe extern "win64" fn create_surface(
    _instance: Handle,
    info: *const SurfaceInfo,
    _callbacks: Callbacks,
    out: *mut *const Surface,
) -> i32 {
    let _linux = SudGuard::enter();
    let window = unsafe { (*info).window };
    unsafe { *out = Box::into_raw(Box::new(Surface { window })) };
    VK_SUCCESS
}

unsafe extern "win64" fn destroy_surface(
    _instance: Handle,
    surface: *mut Surface,
    _callbacks: Callbacks,
) {
    let _linux = SudGuard::enter();
    if !surface.is_null() {
        drop(unsafe { Box::from_raw(surface) });
    }
}

fn family_can_show(card: Handle, family: u32) -> bool {
    type Ask = extern "C" fn(Handle, *mut u32, *mut [u32; 6]);
    let ask = host().and_then(|host| unsafe {
        host.typed::<Ask>(
            DEVICE_OWNER.load(Ordering::Acquire),
            c"vkGetPhysicalDeviceQueueFamilyProperties",
        )
    });
    let Some(ask) = ask else {
        return false;
    };
    let mut count = 0;
    ask(card, &mut count, ptr::null_mut());
    let mut families = vec![[0; 6]; count as usize]; // VkQueueFamilyProperties, which begins with what the queues can do
    ask(card, &mut count, families.as_mut_ptr());
    families
        .get(family as usize)
        .is_some_and(|family| family[0] & QUEUES_THAT_SHOW != 0)
}

unsafe extern "win64" fn family_shows(card: Handle, family: u32) -> u32 {
    let _linux = SudGuard::enter();
    family_can_show(card, family).into()
}

unsafe extern "win64" fn surface_support(
    card: Handle,
    family: u32,
    _surface: *const Surface,
    supported: *mut u32,
) -> i32 {
    let _linux = SudGuard::enter();
    unsafe { *supported = family_can_show(card, family).into() };
    VK_SUCCESS
}

/// The window behind a surface and its inner size
fn window_of(surface: *const Surface) -> Result<(usize, (u32, u32)), i32> {
    let surface = unsafe { surface.as_ref() }.ok_or(VK_ERROR_SURFACE_LOST)?;
    let window = surface.window;
    let size = client_size(window).ok_or(VK_ERROR_SURFACE_LOST)?;
    Ok((window, size))
}

fn capabilities_of(surface: *const Surface) -> Result<Capabilities, i32> {
    let (_, (width, height)) = window_of(surface)?;
    let extent = [width, height];
    Ok(Capabilities {
        min_images: MIN_IMAGES,
        max_images: MAX_IMAGES,
        extent,
        min_extent: extent,
        max_extent: extent,
        max_layers: 1,
        transforms: 1, // as it is
        transform: 1,
        alpha: 1, // opaque
        // Copied from and to, sampled, stored, drawn to, read as an input
        usage: 0x1 | 0x2 | 0x4 | 0x8 | 0x10 | 0x80,
    })
}

fn status(result: Result<(), i32>) -> i32 {
    result.err().unwrap_or(VK_SUCCESS)
}

unsafe extern "win64" fn capabilities(
    _card: Handle,
    surface: *const Surface,
    out: *mut Capabilities,
) -> i32 {
    let _linux = SudGuard::enter();
    status(capabilities_of(surface).map(|found| unsafe { *out = found }))
}

unsafe extern "win64" fn capabilities2(
    _card: Handle,
    info: *const SurfaceInfo2,
    out: *mut Answer2<Capabilities>,
) -> i32 {
    let _linux = SudGuard::enter();
    let found = capabilities_of(unsafe { (*info).surface });
    status(found.map(|found| unsafe { (*out).value = found }))
}

fn format_list() -> [Format; FORMATS.len()] {
    FORMATS.map(|(format, _)| Format {
        format,
        colors: SRGB_NONLINEAR,
    })
}

unsafe extern "win64" fn formats(
    _card: Handle,
    _surface: *const Surface,
    count: *mut u32,
    out: *mut Format,
) -> i32 {
    let _linux = SudGuard::enter();
    unsafe { give_list(&format_list(), count, out) }
}

unsafe extern "win64" fn formats2(
    _card: Handle,
    _info: *const SurfaceInfo2,
    count: *mut u32,
    out: *mut Answer2<Format>,
) -> i32 {
    let _linux = SudGuard::enter();
    let list = format_list();
    if out.is_null() {
        return unsafe { give_list(&list, count, ptr::null_mut()) };
    }
    let mut given = [Format {
        format: 0,
        colors: 0,
    }; FORMATS.len()];
    let room = unsafe { *count } as usize;
    let result = unsafe {
        *count = room.min(given.len()) as u32;
        give_list(&list, count, given.as_mut_ptr())
    };
    for (at, format) in given.iter().take(unsafe { *count } as usize).enumerate() {
        unsafe { (*out.add(at)).value = *format };
    }
    result
}

unsafe extern "win64" fn present_modes(
    _card: Handle,
    _surface: *const Surface,
    count: *mut u32,
    out: *mut u32,
) -> i32 {
    let _linux = SudGuard::enter();
    unsafe { give_list(&PRESENT_MODES, count, out) }
}

unsafe extern "win64" fn rectangles(
    _card: Handle,
    surface: *const Surface,
    count: *mut u32,
    out: *mut [u32; 4],
) -> i32 {
    let _linux = SudGuard::enter();
    match window_of(surface) {
        Ok((_, (width, height))) => unsafe { give_list(&[[0, 0, width, height]], count, out) },
        Err(error) => error,
    }
}

unsafe extern "win64" fn group_capabilities(_device: Handle, out: *mut GroupCapabilities) -> i32 {
    let _linux = SudGuard::enter();
    unsafe {
        (*out).masks = [0; 32];
        (*out).masks[0] = 1;
        (*out).modes = 1; // what a card has drawn, it shows itself
    }
    VK_SUCCESS
}

unsafe extern "win64" fn group_modes(
    _device: Handle,
    _surface: *const Surface,
    modes: *mut u32,
) -> i32 {
    let _linux = SudGuard::enter();
    unsafe { *modes = 1 };
    VK_SUCCESS
}

/// A device whose program wants to show something
struct Device {
    device: Handle,
    functions: Functions,
    /// What kinds of memory there are: their properties
    memory: Vec<u32>,
    /// The family of each queue
    queues: HashMap<Handle, u32>,
}

static DEVICES: Mutex<Vec<Arc<Device>>> = Mutex::new(Vec::new());

/// Nothing here is left half done when a thread panics, which it does not do anyway.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Remembers a new device that may have swapchains.
pub fn add_device(card: Handle, device: Handle, queues: &[QueuesInfo]) -> bool {
    let instance = DEVICE_OWNER.load(Ordering::Acquire);
    let Some(functions) = host().and_then(|host| Functions::find(host, instance)) else {
        return false;
    };
    let mut memory = [0; 130]; // VkPhysicalDeviceMemoryProperties: a count, then properties and heap of each kind
    (functions.memory_properties)(card, &mut memory);
    let kinds = memory[1..].as_chunks::<2>().0.iter().map(|kind| kind[0]);
    let memory = kinds.take(memory[0] as usize).collect();
    let mut known = HashMap::new();
    for info in queues {
        for index in 0..info.count {
            let mut queue = 0;
            if info.flags == 0 {
                (functions.get_queue)(device, info.family, index, &mut queue);
            } else {
                let ask = QueueInfo2 {
                    head: Head::new(1_000_145_003),
                    flags: info.flags,
                    family: info.family,
                    index,
                };
                (functions.get_queue2)(device, &ask, &mut queue);
            }
            known.insert(queue, info.family);
        }
    }
    lock(&DEVICES).push(Arc::new(Device {
        device,
        functions,
        memory,
        queues: known,
    }));
    true
}

pub fn remove_device(device: Handle) {
    lock(&DEVICES).retain(|known| known.device != device);
}

pub fn is_known(device: Handle) -> bool {
    lock(&DEVICES).iter().any(|known| known.device == device)
}

/// The result of a function of Vulkan. The others than success that it may have are not possible where this is used.
fn check(result: i32) -> Result<(), i32> {
    if result == VK_SUCCESS {
        Ok(())
    } else {
        Err(result)
    }
}

/// One image of a swapchain, and where it is shown from
#[derive(Default)]
struct Picture {
    image: Handle,
    memory: Handle,
    stage: Handle,
    stage_memory: Handle,
    /// What the kernel of Windows calls the stage
    shown: u32,
    /// Signalled when the copy into the stage is done
    copied: Handle,
    /// The copy for each family of queues that asked for one, with its pool
    copies: Vec<(u32, Handle, Handle)>,
}

struct State {
    pictures: Vec<Picture>,
    /// Nobody uses these; the one that is free for the longest time comes first.
    free: VecDeque<u32>,
    /// These are to be shown, in this order.
    waiting: VecDeque<u32>,
    /// The thread is busy with a picture.
    showing: bool,
    /// Another swapchain has taken the place.
    retired: bool,
    /// The thread ends when it has shown everything.
    ending: bool,
    thread_runs: bool,
    /// Why nothing can be shown any more
    error: Option<i32>,
}

/// What a program knows as VkSwapchainKHR
pub struct Swapchain {
    device: Arc<Device>,
    screen: Screen,
    window: usize,
    size: (u32, u32),
    pitch: u32,
    mode: u32,
    state: Mutex<State>,
    changed: Condvar,
}

/// Rows begin at multiples of this, which every graphics card can copy to.
const ROW_ALIGNMENT: u32 = 256;

impl Device {
    /// Memory of the first kind that `kinds` allows and that has all of `wanted`
    fn memory_kind(&self, kinds: u32, wanted: u32) -> Option<u32> {
        let has = |kind: usize| kinds >> kind & 1 != 0 && self.memory[kind] & wanted == wanted;
        (0..self.memory.len())
            .find(|&kind| has(kind))
            .map(|kind| kind as u32)
    }
}

impl Swapchain {
    fn new(device: Arc<Device>, info: &SwapchainInfo) -> Result<Self, i32> {
        let (window, _) = window_of(info.surface)?;
        let screen = Screen::open().map_err(|error| {
            eprintln!("[glassbone-vulkan] Windows has no screen for this program: {error:#010x}");
            VK_ERROR_INITIALIZATION_FAILED
        })?;
        let size = (info.extent[0], info.extent[1]);
        let count = info.min_images.clamp(MIN_IMAGES, MAX_IMAGES);
        // What was made is taken back when something else cannot be made.
        let swapchain = Self {
            device,
            screen,
            window,
            size,
            pitch: (size.0 * 4).next_multiple_of(ROW_ALIGNMENT),
            mode: info.mode,
            state: Mutex::new(State {
                pictures: Vec::new(),
                free: (0..count).collect(),
                waiting: VecDeque::new(),
                showing: false,
                retired: false,
                ending: false,
                thread_runs: false,
                error: None,
            }),
            changed: Condvar::new(),
        };
        for _ in 0..count {
            let mut state = lock(&swapchain.state);
            state.pictures.push(Picture::default());
            let picture = state.pictures.last_mut().expect("just put there");
            swapchain.make_image(picture, info)?;
            swapchain.make_stage(picture, info.format)?;
        }
        Ok(swapchain)
    }

    fn make_image(&self, picture: &mut Picture, info: &SwapchainInfo) -> Result<(), i32> {
        const MUTABLE: u32 = 0x8;
        const EXTENDED_USAGE: u32 = 0x100;
        const IN_THE_CARD: u32 = 1;
        let (f, device) = (&self.device.functions, self.device.device);
        let is_mutable = info.flags & MUTABLE_FORMAT != 0;
        let list = if is_mutable {
            unsafe { find_behind(&info.head, FORMAT_LIST) }
        } else {
            ptr::null()
        };
        // Alone, without what is behind it, which may be for swapchains only
        let list = unsafe { list.cast::<FormatList>().as_ref() }.map(|list| FormatList {
            head: Head::new(FORMAT_LIST),
            ..*list
        });
        let create = ImageInfo {
            head: list
                .as_ref()
                .map_or(Head::new(14), |list| Head::before(14, list)),
            flags: if is_mutable {
                MUTABLE | EXTENDED_USAGE
            } else {
                0
            },
            dimensions: 1, // two of them
            format: info.format,
            extent: [self.size.0, self.size.1, 1],
            levels: 1,
            layers: info.layers.max(1),
            samples: 1,
            tiling: 0,
            usage: info.usage | 1, // copied from
            sharing: info.sharing,
            family_count: info.family_count,
            families: info.families,
            layout: 0,
        };
        check((f.create_image)(device, &create, NONE, &mut picture.image))?;
        let mut needs = Requirements::default();
        (f.image_requirements)(device, picture.image, &mut needs);
        let kind = self
            .device
            .memory_kind(needs.kinds, IN_THE_CARD)
            .or_else(|| self.device.memory_kind(needs.kinds, 0))
            .ok_or(VK_ERROR_OUT_OF_DEVICE_MEMORY)?;
        let dedicated = DedicatedInfo {
            head: Head::new(1_000_127_001),
            image: picture.image,
            buffer: 0,
        };
        let allocate = AllocateInfo {
            head: Head::before(5, &dedicated),
            size: needs.size,
            kind,
        };
        check((f.allocate)(device, &allocate, NONE, &mut picture.memory))?;
        check((f.bind_image)(device, picture.image, picture.memory, 0))
    }

    fn make_stage(&self, picture: &mut Picture, format: u32) -> Result<(), i32> {
        const VISIBLE_AND_COHERENT: u32 = 2 | 4;
        const CACHED: u32 = 8;
        let (f, device) = (&self.device.functions, self.device.device);
        let (_, pixels) = FORMATS
            .into_iter()
            .find(|(known, _)| *known == format)
            .ok_or(VK_ERROR_FORMAT_NOT_SUPPORTED)?;
        let external = ExternalInfo {
            head: Head::new(1_000_072_000),
            kinds: DMA_BUF,
        };
        let mut create = BufferInfo {
            head: Head::before(12, &external),
            flags: 0,
            size: u64::from(self.pitch) * u64::from(self.size.1),
            usage: 2, // copied to
            sharing: 0,
            family_count: 0,
            families: ptr::null(),
        };
        check((f.create_buffer)(device, &create, NONE, &mut picture.stage))?;
        let mut needs = Requirements::default();
        (f.buffer_requirements)(device, picture.stage, &mut needs);
        if self
            .device
            .memory_kind(needs.kinds, VISIBLE_AND_COHERENT)
            .is_none()
        {
            // In a virtual machine the driver of its host may have such buffers only on the card. The rule is one of that driver
            // for others that use the buffer. Here only the memory gets another user.
            (f.destroy_buffer)(device, picture.stage, NONE);
            picture.stage = 0;
            create.head = Head::new(12);
            check((f.create_buffer)(device, &create, NONE, &mut picture.stage))?;
            (f.buffer_requirements)(device, picture.stage, &mut needs);
        }
        // The processor reads it, which takes long without the cache.
        let kind = self
            .device
            .memory_kind(needs.kinds, VISIBLE_AND_COHERENT | CACHED)
            .or_else(|| self.device.memory_kind(needs.kinds, VISIBLE_AND_COHERENT))
            .ok_or(VK_ERROR_OUT_OF_DEVICE_MEMORY)?;
        let dedicated = DedicatedInfo {
            head: Head::new(1_000_127_001),
            image: 0,
            buffer: picture.stage,
        };
        let export = ExternalInfo {
            head: Head::before(1_000_072_002, &dedicated),
            kinds: DMA_BUF,
        };
        let allocate = AllocateInfo {
            head: Head::before(5, &export),
            size: needs.size,
            kind,
        };
        check((f.allocate)(
            device,
            &allocate,
            NONE,
            &mut picture.stage_memory,
        ))?;
        check((f.bind_buffer)(
            device,
            picture.stage,
            picture.stage_memory,
            0,
        ))?;
        let ask = MemoryFileInfo {
            head: Head::new(1_000_074_002),
            memory: picture.stage_memory,
            kind: DMA_BUF,
        };
        let mut file = -1;
        check((f.memory_file)(device, &ask, &mut file))?;
        let shown = self
            .screen
            .add_picture(file, needs.size, self.size, self.pitch, pixels);
        super::close_linux_file(file);
        picture.shown = shown.map_err(|error| {
            eprintln!("[glassbone-vulkan] Windows does not take a picture: {error:#010x}");
            VK_ERROR_OUT_OF_DEVICE_MEMORY
        })?;
        let fence = FenceInfo {
            head: Head::new(8),
            flags: 0,
        };
        check((f.create_fence)(device, &fence, NONE, &mut picture.copied))
    }

    /// The commands that copy a picture into its stage, for a queue of this family. They stay the same for every time.
    fn copy_for(&self, picture: &mut Picture, family: u32) -> Result<Handle, i32> {
        const PRESENT_LAYOUT: u32 = 1_000_001_002;
        const COPY_LAYOUT: u32 = 6;
        const COPY_READS: u32 = 0x800;
        const COPY_WRITES: u32 = 0x1000;
        const PROCESSOR_READS: u32 = 0x2000;
        const AT_COPY: u32 = 0x1000;
        const AT_PROCESSOR: u32 = 0x4000;
        const AT_END: u32 = 0x2000;
        if let Some((_, _, commands)) = picture.copies.iter().find(|copy| copy.0 == family) {
            return Ok(*commands);
        }
        let (f, device) = (&self.device.functions, self.device.device);
        let (mut pool, mut commands) = (0, 0);
        let create = PoolInfo {
            head: Head::new(39),
            flags: 0,
            family,
        };
        check((f.create_pool)(device, &create, NONE, &mut pool))?;
        let allocate = CommandsInfo {
            head: Head::new(40),
            pool,
            level: 0,
            count: 1,
        };
        let begin = BeginInfo {
            head: Head::new(42),
            flags: 0,
            inherited: ptr::null(),
        };
        let started = check((f.allocate_commands)(device, &allocate, &mut commands))
            .and_then(|()| check((f.begin)(commands, &begin)));
        if let Err(error) = started {
            (f.destroy_pool)(device, pool, NONE);
            return Err(error);
        }
        let change = |before, after, layout_before, layout_after| ImageBarrier {
            head: Head::new(45),
            before,
            after,
            layout_before,
            layout_after,
            families: SAME_FAMILY,
            image: picture.image,
            part: FIRST_LAYER,
        };
        let nothing = ptr::null();
        let first = change(0, COPY_READS, PRESENT_LAYOUT, COPY_LAYOUT);
        (f.barrier)(
            commands,
            AT_COPY,
            AT_COPY,
            0,
            0,
            nothing,
            0,
            ptr::null(),
            1,
            &first,
        );
        let copy = BufferImageCopy {
            offset: 0,
            row_length: self.pitch / 4,
            height: 0,
            part: [1, 0, 0, 1],
            start: [0; 3],
            extent: [self.size.0, self.size.1, 1],
        };
        (f.copy_to_buffer)(
            commands,
            picture.image,
            COPY_LAYOUT,
            picture.stage,
            1,
            &copy,
        );
        let readable = BufferBarrier {
            head: Head::new(44),
            before: COPY_WRITES,
            after: PROCESSOR_READS,
            families: SAME_FAMILY,
            buffer: picture.stage,
            offset: 0,
            size: u64::MAX,
        };
        let last = change(0, 0, COPY_LAYOUT, PRESENT_LAYOUT);
        let after = AT_PROCESSOR | AT_END;
        (f.barrier)(
            commands, AT_COPY, after, 0, 0, nothing, 1, &readable, 1, &last,
        );
        let result = check((f.end)(commands));
        picture.copies.push((family, pool, commands));
        result.map(|()| commands)
    }

    /// Waits for a picture that nobody uses.
    fn acquire(&self, timeout: u64) -> Result<u32, i32> {
        let until = Instant::now().checked_add(Duration::from_nanos(timeout));
        let mut state = lock(&self.state);
        loop {
            if let Some(error) = state.error {
                return Err(error);
            }
            if state.retired {
                return Err(VK_ERROR_OUT_OF_DATE);
            }
            if let Some(index) = state.free.pop_front() {
                return Ok(index);
            }
            let left = until.map_or(Duration::MAX, |until| {
                until.saturating_duration_since(Instant::now())
            });
            if left.is_zero() {
                return Err(if timeout == 0 {
                    VK_NOT_READY
                } else {
                    VK_TIMEOUT
                });
            }
            state = self.wait(state, left);
        }
    }

    /// Until something changes, or until it is time to look again
    fn wait<'a>(&'a self, state: MutexGuard<'a, State>, most: Duration) -> MutexGuard<'a, State> {
        let woken = self.changed.wait_timeout(state, most.min(REST));
        let (state, result) = woken.unwrap_or_else(|poisoned| poisoned.into_inner());
        if !result.timed_out() {
            return state;
        }
        drop(state);
        pause_point();
        lock(&self.state)
    }

    /// Whether the window still has the size of the pictures
    fn fits(&self) -> Result<(), i32> {
        match client_size(self.window) {
            Some(size) if size == self.size => Ok(()),
            Some(_) => Err(VK_ERROR_OUT_OF_DATE),
            None => Err(VK_ERROR_SURFACE_LOST),
        }
    }

    /// The picture that comes next, with the sign that it is copied and its name in Windows. None: the swapchain ends.
    fn next(&self) -> Option<(u32, Handle, u32)> {
        let mut state = lock(&self.state);
        state.showing = false;
        self.changed.notify_all();
        loop {
            if let Some(index) = state.waiting.pop_front() {
                state.showing = true;
                let picture = &state.pictures[index as usize];
                return Some((index, picture.copied, picture.shown));
            }
            if state.ending {
                return None;
            }
            state = self.wait(state, REST);
        }
    }

    /// In the thread of the swapchain
    fn show_all(&self) {
        let (f, device) = (&self.device.functions, self.device.device);
        let mut count = 0;
        let mut complained = false;
        while let Some((index, copied, shown)) = self.next() {
            let wait = |time| (f.wait_for_fences)(device, 1, &copied, 1, time);
            let done = check(wait_in_parts(u64::MAX, wait))
                .and_then(|()| check((f.reset_fences)(device, 1, &copied)));
            if let Err(error) = done {
                lock(&self.state).error = Some(error);
                continue;
            }
            let is_replaced = self.mode == MAILBOX && !lock(&self.state).waiting.is_empty();
            if !is_replaced {
                if matches!(self.mode, FIFO | FIFO_RELAXED) {
                    self.screen.wait_for_vertical_blank();
                }
                count += 1;
                let result = self.screen.show(shown, self.window, self.size, count);
                if result.is_err_and(screen::is_gone) {
                    lock(&self.state).retired = true; // The program makes a new swapchain, and that one gets a new device.
                } else if let (Err(error), false) = (result, complained)
                    && !screen::cannot_be_seen(error)
                {
                    eprintln!("[glassbone-vulkan] a picture is not shown: {error:#010x}");
                    complained = true;
                }
            }
            lock(&self.state).free.push_back(index);
        }
    }

    /// Waits until everything is shown, and lets the thread end then.
    fn finish(&self, for_ever: bool) {
        let mut state = lock(&self.state);
        state.retired = true;
        state.ending |= for_ever;
        self.changed.notify_all();
        while state.thread_runs && (for_ever || state.showing || !state.waiting.is_empty()) {
            state = self.wait(state, REST);
        }
    }
}

impl Swapchain {
    /// Gives back everything that belongs to the device.
    fn release(&self) {
        let (f, device) = (&self.device.functions, self.device.device);
        for picture in lock(&self.state).pictures.drain(..) {
            for (_, pool, _) in &picture.copies {
                (f.destroy_pool)(device, *pool, NONE);
            }
            if picture.shown != 0 {
                self.screen.remove_picture(picture.shown);
            }
            (f.destroy_fence)(device, picture.copied, NONE);
            (f.destroy_buffer)(device, picture.stage, NONE);
            (f.free)(device, picture.stage_memory, NONE);
            (f.destroy_image)(device, picture.image, NONE);
            (f.free)(device, picture.memory, NONE);
        }
    }
}

impl Drop for Swapchain {
    fn drop(&mut self) {
        self.release();
    }
}

const FORMAT_LIST: u32 = 1_000_147_000;

/// VkImageFormatListCreateInfo
#[repr(C)]
struct FormatList {
    head: Head,
    count: u32,
    formats: *const u32,
}

/// The structure of this kind in the chain behind `head`, or null
///
/// # Safety
/// It is a chain as Vulkan has them.
unsafe fn find_behind(head: &Head, kind: u32) -> *const Head {
    let mut at = head.next.cast::<Head>();
    while let Some(found) = unsafe { at.as_ref() } {
        if found.kind == kind {
            break;
        }
        at = found.next.cast();
    }
    at
}

/// The first function of the thread of a swapchain
unsafe extern "win64" fn thread(swapchain: *mut c_void) -> u32 {
    let _linux = SudGuard::enter();
    let swapchain = unsafe { Arc::from_raw(swapchain.cast_const().cast::<Swapchain>()) };
    swapchain.show_all();
    let mut state = lock(&swapchain.state);
    state.thread_runs = false;
    swapchain.changed.notify_all();
    0
}

unsafe extern "win64" fn create_swapchain(
    device: Handle,
    info: *const SwapchainInfo,
    _callbacks: Callbacks,
    out: *mut *const Swapchain,
) -> i32 {
    let _linux = SudGuard::enter();
    let info = unsafe { &*info };
    if let Some(old) = unsafe { info.old.as_ref() } {
        old.finish(false);
    }
    let known = lock(&DEVICES)
        .iter()
        .find(|known| known.device == device)
        .cloned();
    let Some(known) = known else {
        return VK_ERROR_INITIALIZATION_FAILED;
    };
    let swapchain = match Swapchain::new(known, info) {
        Ok(swapchain) => Arc::new(swapchain),
        Err(error) => return error,
    };
    lock(&swapchain.state).thread_runs = true;
    let for_the_thread = Arc::into_raw(swapchain.clone());
    unsafe {
        if !start_thread(thread, for_the_thread.cast_mut().cast()) {
            drop(Arc::from_raw(for_the_thread));
            return VK_ERROR_INITIALIZATION_FAILED;
        }
        *out = Arc::into_raw(swapchain);
    }
    VK_SUCCESS
}

unsafe extern "win64" fn destroy_swapchain(
    _device: Handle,
    swapchain: *const Swapchain,
    _callbacks: Callbacks,
) {
    let _linux = SudGuard::enter();
    if swapchain.is_null() {
        return;
    }
    let swapchain = unsafe { Arc::from_raw(swapchain) };
    swapchain.finish(true);
    // Now, and not when the thread lets go of it: the program may destroy its device next.
    swapchain.release();
}

unsafe extern "win64" fn images(
    _device: Handle,
    swapchain: *const Swapchain,
    count: *mut u32,
    out: *mut Handle,
) -> i32 {
    let _linux = SudGuard::enter();
    let state = lock(unsafe { &(*swapchain).state });
    let list: Vec<_> = state.pictures.iter().map(|picture| picture.image).collect();
    unsafe { give_list(&list, count, out) }
}

unsafe extern "win64" fn acquire(
    _device: Handle,
    swapchain: *const Swapchain,
    timeout: u64,
    semaphore: Handle,
    fence: Handle,
    index: *mut u32,
) -> i32 {
    let _linux = SudGuard::enter();
    acquire_for(unsafe { &*swapchain }, timeout, semaphore, fence, index)
}

unsafe extern "win64" fn acquire2(
    _device: Handle,
    info: *const AcquireInfo,
    index: *mut u32,
) -> i32 {
    let _linux = SudGuard::enter();
    let info = unsafe { &*info };
    let swapchain = unsafe { &*info.swapchain };
    acquire_for(swapchain, info.timeout, info.semaphore, info.fence, index)
}

fn acquire_for(
    swapchain: &Swapchain,
    timeout: u64,
    semaphore: Handle,
    fence: Handle,
    index: *mut u32,
) -> i32 {
    // A semaphore or fence takes over what a file says, once. No file says: it is done.
    const ONCE: u32 = 1;
    const DONE: i32 = -1;
    let found = swapchain.fits().and_then(|()| swapchain.acquire(timeout));
    let found = match found {
        Ok(found) => found,
        Err(result) => return result,
    };
    let (f, device) = (&swapchain.device.functions, swapchain.device.device);
    let done = |kind, object, of_object| ImportInfo {
        head: Head::new(kind),
        object,
        flags: ONCE,
        kind: of_object,
        file: DONE,
    };
    let mut result = Ok(());
    if semaphore != 0 {
        result = check((f.import_semaphore)(
            device,
            &done(1_000_079_000, semaphore, 0x10),
        ));
    }
    if fence != 0 && result.is_ok() {
        result = check((f.import_fence)(device, &done(1_000_115_000, fence, 0x8)));
    }
    if result.is_err() {
        lock(&swapchain.state).free.push_front(found);
        return status(result);
    }
    unsafe { *index = found };
    VK_SUCCESS
}

unsafe extern "win64" fn present(queue: Handle, info: *const PresentInfo) -> i32 {
    let _linux = SudGuard::enter();
    let info = unsafe { &*info };
    let count = info.count as usize;
    let shown: Vec<(&Swapchain, u32)> = (0..count)
        .map(|at| unsafe { (&**info.swapchains.add(at), *info.images.add(at)) })
        .collect();
    let copied = copy_all(queue, info, &shown);
    let mut worst = VK_SUCCESS;
    for (at, (swapchain, index)) in shown.iter().enumerate() {
        let result = match copied {
            Ok(()) => {
                let mut state = lock(&swapchain.state);
                state.waiting.push_back(*index);
                swapchain.changed.notify_all();
                status(state.error.map_or(Ok(()), Err).and_then(|()| {
                    drop(state);
                    swapchain.fits()
                }))
            }
            Err(error) => error,
        };
        if !info.results.is_null() {
            unsafe { *info.results.add(at) = result };
        }
        worst = worst.min(result);
    }
    worst
}

/// Lets the queue copy the pictures after the semaphores of the program. Each has its own sign for the end of that.
fn copy_all(queue: Handle, info: &PresentInfo, shown: &[(&Swapchain, u32)]) -> Result<(), i32> {
    const AT_COPY: u32 = 0x1000;
    let Some((first, _)) = shown.first() else {
        return Ok(());
    };
    let device = &first.device;
    let Some(&family) = device.queues.get(&queue) else {
        return Err(VK_ERROR_INITIALIZATION_FAILED);
    };
    let mut commands = Vec::with_capacity(shown.len());
    let mut signs = Vec::with_capacity(shown.len());
    for (swapchain, index) in shown {
        let mut state = lock(&swapchain.state);
        let picture = &mut state.pictures[*index as usize];
        commands.push(swapchain.copy_for(picture, family)?);
        signs.push(picture.copied);
    }
    let stages = vec![AT_COPY; info.wait_count as usize];
    let submit = SubmitInfo {
        head: Head::new(4),
        wait_count: info.wait_count,
        waits: info.waits,
        wait_stages: stages.as_ptr(),
        command_count: commands.len() as u32,
        commands: commands.as_ptr(),
        signal_count: 0,
        signals: ptr::null(),
    };
    let submit_to_queue = device.functions.submit;
    check(submit_to_queue(queue, 1, &submit, signs[0]))?;
    // The others come when all before them is done.
    signs[1..]
        .iter()
        .try_for_each(|&sign| check(submit_to_queue(queue, 0, ptr::null(), sign)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::offset_of;

    #[test]
    fn structures_have_the_sizes_of_vulkan() {
        assert_eq!(size_of::<QueuesInfo>(), 40);
        assert_eq!(size_of::<QueueInfo2>(), 32);
        assert_eq!(size_of::<ImageInfo>(), 88);
        assert_eq!(size_of::<BufferInfo>(), 56);
        assert_eq!(size_of::<AllocateInfo>(), 32);
        assert_eq!(size_of::<BufferBarrier>(), 56);
        assert_eq!(size_of::<ImageBarrier>(), 72);
        assert_eq!(size_of::<BufferImageCopy>(), 56);
        assert_eq!(size_of::<SubmitInfo>(), 72);
        assert_eq!(size_of::<ImportInfo>(), 40);
        assert_eq!(size_of::<SwapchainInfo>(), 104);
        assert_eq!(offset_of!(SwapchainInfo, mode), 88);
        assert_eq!(size_of::<AcquireInfo>(), 56);
        assert_eq!(size_of::<PresentInfo>(), 64);
        assert_eq!(size_of::<Capabilities>(), 52);
        assert_eq!(size_of::<Answer2<Capabilities>>(), 72);
        assert_eq!(size_of::<Answer2<Format>>(), 24);
        assert_eq!(size_of::<GroupCapabilities>(), 152);
        assert_eq!(size_of::<SurfaceInfo>(), 40);
        assert_eq!(size_of::<FormatList>(), 32);
    }

    #[test]
    fn a_structure_is_found_in_its_chain() {
        let last = Head::new(FORMAT_LIST);
        let first = Head::before(7, &last);
        let info = Head::before(1_000_001_000, &first);
        assert_eq!(unsafe { find_behind(&info, FORMAT_LIST) }, &raw const last);
        assert!(unsafe { find_behind(&info, 8) }.is_null());
    }

    #[test]
    fn every_function_of_a_swapchain_is_there() {
        for name in [
            "vkCreateSwapchainKHR",
            "vkDestroySwapchainKHR",
            "vkGetSwapchainImagesKHR",
            "vkAcquireNextImageKHR",
            "vkQueuePresentKHR",
        ] {
            assert!(function_of_devices(name).is_some(), "{name}");
            assert!(function(name).is_some(), "{name}");
        }
        assert!(function_of_devices("vkGetPhysicalDeviceSurfaceFormatsKHR").is_none());
        assert!(function("vkQueueSubmit").is_none());
    }
}
