//! Pictures in the memory of Linux' graphics driver, for whoever needs their pixels.
//!
//! A compositor shows such a picture as it is. A picture for a file, or for a compositor that takes no such memory, has to be in memory
//! that the processor reads quickly. The graphics card copies it there: the memory of a graphics driver is slow for the processor, and
//! some drivers do not let it in at all.

use glassbone_uapi::GbScreenPicture;
use std::ffi::{CStr, c_char, c_int, c_void};
use std::fs::File;
use std::io::{Seek, SeekFrom};
use std::os::fd::{AsRawFd, IntoRawFd, OwnedFd};
use std::ptr;

const LIBRARY: &CStr = c"libvulkan.so.1";
const LOAD_NOW: c_int = 2;

/// A picture that several programs use has two or three of them. More are from before a change of the size.
const MOST_IMAGES: usize = 4;
const BYTES_PER_PIXEL: usize = 4;

const FORMAT_XR24: u32 = u32::from_le_bytes(*b"XR24");
const FORMAT_AR24: u32 = u32::from_le_bytes(*b"AR24");
const FORMAT_XB24: u32 = u32::from_le_bytes(*b"XB24");
const FORMAT_AB24: u32 = u32::from_le_bytes(*b"AB24");

type Handle = u64;
pub type Object = *mut c_void;
type Function = unsafe extern "C" fn();

const NEEDED: [&CStr; 2] = [
    c"VK_KHR_external_memory_fd",
    c"VK_EXT_external_memory_dma_buf",
];
/// What describes the layout of memory that comes from somebody else, and what that needs before Vulkan 1.2
const LAYOUTS: [&CStr; 2] = [
    c"VK_EXT_image_drm_format_modifier",
    c"VK_KHR_image_format_list",
];

const VULKAN_1_1: u32 = 1 << 22 | 1 << 12;
const DMA_BUF: u32 = 0x200;
const FORMAT_BGRA: i32 = 44; // VK_FORMAT_B8G8R8A8_UNORM
const FORMAT_RGBA: i32 = 37; // VK_FORMAT_R8G8B8A8_UNORM
const TILING_LINEAR: i32 = 1;
const TILING_MODIFIER: i32 = 1_000_158_000;
const USED_AS_SOURCE: u32 = 0x1;
const USED_AS_TARGET: u32 = 0x2;
const FEATURE_DEDICATED: u32 = 0x1;
const FEATURE_IMPORTABLE: u32 = 0x4;
const ASPECT_COLOR: u32 = 0x1;
const LAYOUT_GENERAL: i32 = 1;
const ACCESS_READ: u32 = 0x800;
const ACCESS_WRITE: u32 = 0x1000;
const ACCESS_HOST_READ: u32 = 0x2000;
const STAGE_TOP: u32 = 0x1;
const STAGE_COPY: u32 = 0x1000;
const STAGE_HOST: u32 = 0x4000;
const FAMILY_EXTERNAL: u32 = !1; // VK_QUEUE_FAMILY_EXTERNAL
const MEMORY_ON_CARD: u32 = 0x1;
const MEMORY_VISIBLE: u32 = 0x2 | 0x4; // for the processor, and without telling the card
const MEMORY_CACHED: u32 = 0x8;
const A_SECOND: u64 = 1_000_000_000;

unsafe extern "C" {
    fn dlopen(name: *const c_char, mode: c_int) -> *mut c_void;
    fn dlsym(library: *mut c_void, name: *const c_char) -> *mut c_void;
}

/// The structures of Vulkan that are used here, each with its number
pub mod vk {
    use super::{Handle, Object};
    use std::ffi::{c_char, c_void};
    use std::ptr;

    macro_rules! structures {
        ($($name:ident = $kind:expr => { $($field:ident: $type:ty = $value:expr),* $(,)? })*) => {$(
            #[repr(C)]
            #[derive(Clone, Copy)]
            pub struct $name {
                pub kind: i32,
                pub next: *const c_void,
                $(pub $field: $type,)*
            }

            impl Default for $name {
                fn default() -> Self {
                    Self { kind: $kind, next: ptr::null(), $($field: $value,)* }
                }
            }
        )*};
    }

    type Names = *const *const c_char;

    structures! {
        ApplicationInfo = 0 => {
            application: *const c_char = ptr::null(), application_version: u32 = 0,
            engine: *const c_char = ptr::null(), engine_version: u32 = 0, version: u32 = super::VULKAN_1_1,
        }
        InstanceCreateInfo = 1 => {
            flags: u32 = 0, application: *const ApplicationInfo = ptr::null(),
            layer_count: u32 = 0, layers: Names = ptr::null(),
            extension_count: u32 = 0, extensions: Names = ptr::null(),
        }
        DeviceQueueCreateInfo = 2 => {
            flags: u32 = 0, family: u32 = 0, count: u32 = 1, priorities: *const f32 = &1.0,
        }
        DeviceCreateInfo = 3 => {
            flags: u32 = 0, queue_count: u32 = 1, queues: *const DeviceQueueCreateInfo = ptr::null(),
            layer_count: u32 = 0, layers: Names = ptr::null(),
            extension_count: u32 = 0, extensions: Names = ptr::null(), features: *const c_void = ptr::null(),
        }
        SubmitInfo = 4 => {
            wait_count: u32 = 0, waits: *const Handle = ptr::null(), wait_stages: *const u32 = ptr::null(),
            command_count: u32 = 1, commands: *const Object = ptr::null(),
            signal_count: u32 = 0, signals: *const Handle = ptr::null(),
        }
        MemoryAllocateInfo = 5 => { size: u64 = 0, kind_of_memory: u32 = 0 }
        FenceCreateInfo = 8 => { flags: u32 = 0 }
        BufferCreateInfo = 12 => {
            flags: u32 = 0, size: u64 = 0, usage: u32 = super::USED_AS_TARGET, sharing: i32 = 0,
            family_count: u32 = 0, families: *const u32 = ptr::null(),
        }
        ImageCreateInfo = 14 => {
            flags: u32 = 0, dimensions: i32 = 1, format: i32 = 0, extent: [u32; 3] = [0, 0, 1],
            levels: u32 = 1, layers: u32 = 1, samples: u32 = 1, tiling: i32 = 0, usage: u32 = super::USED_AS_SOURCE,
            sharing: i32 = 0, family_count: u32 = 0, families: *const u32 = ptr::null(), layout: i32 = 0,
        }
        CommandPoolCreateInfo = 39 => { flags: u32 = 2, family: u32 = 0 }
        CommandBufferAllocateInfo = 40 => { pool: Handle = 0, level: i32 = 0, count: u32 = 1 }
        CommandBufferBeginInfo = 42 => { flags: u32 = 1, inheritance: *const c_void = ptr::null() }
        ImageMemoryBarrier = 45 => {
            from_access: u32 = 0, to_access: u32 = 0, from_layout: i32 = super::LAYOUT_GENERAL,
            to_layout: i32 = super::LAYOUT_GENERAL, from_family: u32 = 0, to_family: u32 = 0,
            image: Handle = 0, aspect: u32 = super::ASPECT_COLOR, level: u32 = 0, levels: u32 = 1, layer: u32 = 0,
            layers: u32 = 1,
        }
        MemoryBarrier = 46 => { from_access: u32 = 0, to_access: u32 = 0 }
        ImageFormatProperties = 1_000_059_003 => { limits: [u64; 4] = [0; 4] }
        ImageFormatInfo = 1_000_059_004 => {
            format: i32 = 0, dimensions: i32 = 1, tiling: i32 = 0, usage: u32 = super::USED_AS_SOURCE, flags: u32 = 0,
        }
        ExternalImageFormatInfo = 1_000_071_000 => { handles: u32 = super::DMA_BUF }
        ExternalImageFormatProperties = 1_000_071_001 => {
            features: u32 = 0, from_imported: u32 = 0, compatible: u32 = 0,
        }
        ExternalMemoryImageCreateInfo = 1_000_072_001 => { handles: u32 = super::DMA_BUF }
        ImportMemoryFile = 1_000_074_000 => { handle_kind: u32 = super::DMA_BUF, file: i32 = -1 }
        MemoryDedicatedAllocateInfo = 1_000_127_001 => { image: Handle = 0, buffer: Handle = 0 }
        ImageModifierInfo = 1_000_158_002 => {
            modifier: u64 = 0, sharing: i32 = 0, family_count: u32 = 0, families: *const u32 = ptr::null(),
        }
        ImageModifierCreateInfo = 1_000_158_004 => {
            modifier: u64 = 0, plane_count: u32 = 1, planes: *const Layout = ptr::null(),
        }
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct Layout {
        pub offset: u64,
        pub size: u64,
        pub row_pitch: u64,
        pub array_pitch: u64,
        pub depth_pitch: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct Requirements {
        pub size: u64,
        pub alignment: u64,
        pub kinds: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct MemoryKinds {
        pub count: u32,
        pub kinds: [[u32; 2]; 32], // properties, heap
        pub heap_count: u32,
        pub heaps: [[u64; 2]; 16],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Facts {
        pub version: u32,
        pub driver_version: u32,
        pub vendor: u32,
        pub device: u32,
        pub kind: i32,
        pub name: [u8; 256],
        pub cache: [u8; 16],
        pub limits: [u64; 66], // and what the card can do with parts of a picture
    }

    impl Facts {
        /// How often in a second the card counts for the times of its work
        pub fn clock(&self) -> u64 {
            // timestampPeriod, a number of nanoseconds, in the first half of these 8 bytes
            let nanoseconds = f32::from_bits(self.limits[53] as u32);
            match nanoseconds > 0.0 {
                true => (1e9 / f64::from(nanoseconds)).round() as u64,
                false => 0,
            }
        }
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct ImageCopy {
        pub offset: u64,
        pub row_length: u32,
        pub height: u32,
        pub aspect: u32,
        pub level: u32,
        pub layer: u32,
        pub layers: u32,
        pub image_offset: [i32; 3],
        pub extent: [u32; 3],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub struct Extension {
        pub name: [u8; 256],
        pub version: u32,
    }
}

/// The functions of Vulkan that are used here
macro_rules! functions {
    ($table:ident: $($name:ident $vulkan:literal ($($type:ty),*) $(-> $result:ty)?;)*) => {
        struct $table {
            $($name: unsafe extern "C" fn($($type),*) $(-> $result)?,)*
        }

        impl $table {
            fn find(find: impl Fn(&CStr) -> Option<Function>) -> Result<Self, String> {
                Ok(Self {
                    $($name: {
                        let at = find($vulkan).ok_or_else(|| format!("Vulkan has no {}", $vulkan.to_string_lossy()))?;
                        // SAFETY: the type is that of the function with this name.
                        unsafe { std::mem::transmute::<Function, unsafe extern "C" fn($($type),*) $(-> $result)?>(at) }
                    },)*
                })
            }
        }
    };
}

type FindFunction = unsafe extern "C" fn(Object, *const c_char) -> Option<Function>;

functions! { OfInstance:
    destroy_instance c"vkDestroyInstance" (Object, *const c_void);
    cards c"vkEnumeratePhysicalDevices" (Object, *mut u32, *mut Object) -> i32;
    extensions c"vkEnumerateDeviceExtensionProperties" (Object, *const c_char, *mut u32, *mut vk::Extension) -> i32;
    facts c"vkGetPhysicalDeviceProperties" (Object, *mut vk::Facts);
    memory_kinds c"vkGetPhysicalDeviceMemoryProperties" (Object, *mut vk::MemoryKinds);
    image_format c"vkGetPhysicalDeviceImageFormatProperties2"
        (Object, *const vk::ImageFormatInfo, *mut vk::ImageFormatProperties) -> i32;
    create_device c"vkCreateDevice" (Object, *const vk::DeviceCreateInfo, *const c_void, *mut Object) -> i32;
    find c"vkGetDeviceProcAddr" (Object, *const c_char) -> Option<Function>;
}

functions! { OfDevice:
    destroy_device c"vkDestroyDevice" (Object, *const c_void);
    queue c"vkGetDeviceQueue" (Object, u32, u32, *mut Object);
    create_pool c"vkCreateCommandPool" (Object, *const vk::CommandPoolCreateInfo, *const c_void, *mut Handle) -> i32;
    destroy_pool c"vkDestroyCommandPool" (Object, Handle, *const c_void);
    create_commands c"vkAllocateCommandBuffers" (Object, *const vk::CommandBufferAllocateInfo, *mut Object) -> i32;
    create_fence c"vkCreateFence" (Object, *const vk::FenceCreateInfo, *const c_void, *mut Handle) -> i32;
    destroy_fence c"vkDestroyFence" (Object, Handle, *const c_void);
    reset_fences c"vkResetFences" (Object, u32, *const Handle) -> i32;
    wait_fences c"vkWaitForFences" (Object, u32, *const Handle, u32, u64) -> i32;
    create_image c"vkCreateImage" (Object, *const vk::ImageCreateInfo, *const c_void, *mut Handle) -> i32;
    destroy_image c"vkDestroyImage" (Object, Handle, *const c_void);
    image_needs c"vkGetImageMemoryRequirements" (Object, Handle, *mut vk::Requirements);
    image_layout c"vkGetImageSubresourceLayout" (Object, Handle, *const [u32; 3], *mut vk::Layout);
    bind_image c"vkBindImageMemory" (Object, Handle, Handle, u64) -> i32;
    create_buffer c"vkCreateBuffer" (Object, *const vk::BufferCreateInfo, *const c_void, *mut Handle) -> i32;
    destroy_buffer c"vkDestroyBuffer" (Object, Handle, *const c_void);
    buffer_needs c"vkGetBufferMemoryRequirements" (Object, Handle, *mut vk::Requirements);
    bind_buffer c"vkBindBufferMemory" (Object, Handle, Handle, u64) -> i32;
    allocate c"vkAllocateMemory" (Object, *const vk::MemoryAllocateInfo, *const c_void, *mut Handle) -> i32;
    free c"vkFreeMemory" (Object, Handle, *const c_void);
    map c"vkMapMemory" (Object, Handle, u64, u64, u32, *mut *mut c_void) -> i32;
    begin c"vkBeginCommandBuffer" (Object, *const vk::CommandBufferBeginInfo) -> i32;
    end c"vkEndCommandBuffer" (Object) -> i32;
    barrier c"vkCmdPipelineBarrier" (Object, u32, u32, u32, u32, *const vk::MemoryBarrier, u32, *const c_void, u32,
        *const vk::ImageMemoryBarrier);
    copy c"vkCmdCopyImageToBuffer" (Object, Handle, i32, Handle, u32, *const vk::ImageCopy);
    submit c"vkQueueSubmit" (Object, u32, *const vk::SubmitInfo, Handle) -> i32;
}

fn done(result: i32, what: &str) -> Result<(), String> {
    match result {
        0 => Ok(()),
        error => Err(format!("{what}: Vulkan error {error}")),
    }
}

/// A kind of memory among `kinds` with everything that is `needed`, and if there is one also with what is `wanted`
fn kind_of_memory(all: &vk::MemoryKinds, kinds: u32, needed: u32, wanted: u32) -> Option<u32> {
    let has = |i: u32, what: u32| all.kinds[i as usize][0] & what == what;
    let mut fitting = (0..all.count).filter(|&i| kinds & 1 << i != 0 && has(i, needed));
    let first = fitting.clone().next()?;
    Some(fitting.find(|&i| has(i, wanted)).unwrap_or(first))
}

/// The pixels as blue, green, red and something, from a picture whose first byte is red
fn turn_colours(pixels: &mut [u8]) {
    for pixel in pixels.as_chunks_mut::<BYTES_PER_PIXEL>().0 {
        pixel.swap(0, 2);
    }
}

/// A picture of somebody else
struct Image {
    memory_number: u64,
    size: (u32, u32),
    image: Handle,
    memory: Handle,
}

/// Memory for a copy
#[derive(Clone, Copy)]
struct Copy {
    buffer: Handle,
    memory: Handle,
    pixels: *mut u8,
    size: usize,
}

/// Linux' Vulkan
pub struct Instance {
    object: Object,
    functions: OfInstance,
}

impl Drop for Instance {
    fn drop(&mut self) {
        unsafe { (self.functions.destroy_instance)(self.object, ptr::null()) }
    }
}

impl Instance {
    pub fn new() -> Result<Self, String> {
        type Create =
            unsafe extern "C" fn(*const vk::InstanceCreateInfo, *const c_void, *mut Object) -> i32;
        // It stays loaded: drivers do not take it well when they are unloaded.
        let library = unsafe { dlopen(LIBRARY.as_ptr(), LOAD_NOW) };
        let find = (!library.is_null())
            .then(|| unsafe { dlsym(library, c"vkGetInstanceProcAddr".as_ptr()) })
            .filter(|at| !at.is_null())
            .ok_or("Linux has no Vulkan here (libvulkan.so.1)")?;
        let find = unsafe { std::mem::transmute::<*mut c_void, FindFunction>(find) };
        let create = unsafe { find(ptr::null_mut(), c"vkCreateInstance".as_ptr()) }
            .ok_or("Vulkan has no vkCreateInstance")?;
        let create = unsafe { std::mem::transmute::<Function, Create>(create) };
        let application = vk::ApplicationInfo::default();
        let info = vk::InstanceCreateInfo {
            application: &application,
            ..Default::default()
        };
        let mut object = ptr::null_mut();
        done(
            unsafe { create(&info, ptr::null(), &mut object) },
            "vkCreateInstance",
        )?;
        Ok(Self {
            object,
            functions: OfInstance::find(|name| unsafe { find(object, name.as_ptr()) })?,
        })
    }

    pub fn cards(&self) -> Vec<Object> {
        let mut count = 0;
        unsafe { (self.functions.cards)(self.object, &mut count, ptr::null_mut()) };
        let mut cards = vec![ptr::null_mut(); count as usize];
        unsafe { (self.functions.cards)(self.object, &mut count, cards.as_mut_ptr()) };
        cards.truncate(count as usize);
        cards
    }

    /// What the driver says about a card
    pub fn facts(&self, card: Object) -> vk::Facts {
        const { assert!(size_of::<vk::Facts>() == 824) };
        // SAFETY: only numbers, for which 0 is a value
        let mut facts: vk::Facts = unsafe { std::mem::zeroed() };
        unsafe { (self.functions.facts)(card, &mut facts) };
        facts
    }

    /// The memory that is close to the card, in bytes
    pub fn memory_on(&self, card: Object) -> u64 {
        let mut kinds = vk::MemoryKinds::default();
        unsafe { (self.functions.memory_kinds)(card, &mut kinds) };
        let heaps = &kinds.heaps[..kinds.heap_count as usize];
        heaps
            .iter()
            .filter(|[_, flags]| *flags as u32 & MEMORY_ON_CARD != 0)
            .map(|[bytes, _]| bytes)
            .sum()
    }

    fn has(&self, card: Object, wanted: &[&CStr]) -> bool {
        let list = self.functions.extensions;
        let mut count = 0;
        unsafe { list(card, ptr::null(), &mut count, ptr::null_mut()) };
        let mut all = vec![
            vk::Extension {
                name: [0; 256],
                version: 0
            };
            count as usize
        ];
        unsafe { list(card, ptr::null(), &mut count, all.as_mut_ptr()) };
        wanted.iter().all(|wanted| {
            all.iter()
                .any(|one| CStr::from_bytes_until_nul(&one.name) == Ok(wanted))
        })
    }
}

/// A graphics card that copies pictures
pub struct Reader {
    device: Object,
    functions: OfDevice,
    instance: Instance,
    card: Object,
    kinds: vk::MemoryKinds,
    has_layouts: bool,
    queue: Object,
    pool: Handle,
    commands: Object,
    fence: Handle,
    images: Vec<Image>,
    copy: Option<Copy>,
}

impl Drop for Reader {
    fn drop(&mut self) {
        while !self.images.is_empty() {
            self.forget_oldest();
        }
        self.free_copy();
        unsafe {
            (self.functions.destroy_fence)(self.device, self.fence, ptr::null());
            (self.functions.destroy_pool)(self.device, self.pool, ptr::null());
            (self.functions.destroy_device)(self.device, ptr::null());
        }
    }
}

impl Reader {
    /// The first card that takes this picture. With more than one card the memory belongs to one of them.
    pub fn for_picture(picture: &GbScreenPicture, file: &OwnedFd) -> Result<Self, String> {
        let mut problem = "no graphics card takes memory from another program".to_owned();
        let count = Instance::new()?.cards().len();
        for number in 0..count {
            let found = Self::of_card(Instance::new()?, number).and_then(|mut reader| {
                let own = file.try_clone().map_err(|e| e.to_string())?;
                reader.read(picture, own).map(|_| ())?;
                Ok(reader)
            });
            match found {
                Ok(reader) => return Ok(reader),
                Err(e) => problem = e,
            }
        }
        Err(problem)
    }

    fn of_card(instance: Instance, number: usize) -> Result<Self, String> {
        let card = *instance
            .cards()
            .get(number)
            .ok_or("the graphics card is gone")?;
        if !instance.has(card, &NEEDED) {
            return Err("the graphics driver takes no memory from another program".into());
        }
        let has_layouts = instance.has(card, &LAYOUTS);
        let names: Vec<_> = NEEDED
            .iter()
            .chain(LAYOUTS.iter().filter(|_| has_layouts))
            .map(|name| name.as_ptr())
            .collect();
        let queues = vk::DeviceQueueCreateInfo::default();
        let info = vk::DeviceCreateInfo {
            queues: &queues,
            extension_count: names.len() as u32,
            extensions: names.as_ptr(),
            ..Default::default()
        };
        let mut device = ptr::null_mut();
        done(
            unsafe { (instance.functions.create_device)(card, &info, ptr::null(), &mut device) },
            "vkCreateDevice",
        )?;
        let find = instance.functions.find;
        let functions = OfDevice::find(|name| unsafe { find(device, name.as_ptr()) })?;
        let mut kinds = vk::MemoryKinds::default();
        unsafe { (instance.functions.memory_kinds)(card, &mut kinds) };
        let mut reader = Self {
            device,
            functions,
            instance,
            card,
            kinds,
            has_layouts,
            queue: ptr::null_mut(),
            pool: 0,
            commands: ptr::null_mut(),
            fence: 0,
            images: Vec::new(),
            copy: None,
        };
        reader.prepare()?;
        Ok(reader)
    }

    fn prepare(&mut self) -> Result<(), String> {
        let of = &self.functions;
        unsafe {
            (of.queue)(self.device, 0, 0, &mut self.queue);
            let info = vk::CommandPoolCreateInfo::default();
            let made = (of.create_pool)(self.device, &info, ptr::null(), &mut self.pool);
            done(made, "vkCreateCommandPool")?;
            let info = vk::CommandBufferAllocateInfo {
                pool: self.pool,
                ..Default::default()
            };
            let made = (of.create_commands)(self.device, &info, &mut self.commands);
            done(made, "vkAllocateCommandBuffers")?;
            let info = vk::FenceCreateInfo::default();
            let made = (of.create_fence)(self.device, &info, ptr::null(), &mut self.fence);
            done(made, "vkCreateFence")
        }
    }

    fn forget_oldest(&mut self) {
        let old = self.images.remove(0);
        unsafe {
            (self.functions.destroy_image)(self.device, old.image, ptr::null());
            (self.functions.free)(self.device, old.memory, ptr::null());
        }
    }

    fn free_copy(&mut self) {
        if let Some(old) = self.copy.take() {
            unsafe {
                (self.functions.destroy_buffer)(self.device, old.buffer, ptr::null());
                (self.functions.free)(self.device, old.memory, ptr::null());
            }
        }
    }

    /// Whether this card takes an image whose layout is said, and whether that wants memory of its own
    fn takes_layout(&self, format: i32, modifier: u64) -> Option<bool> {
        if !self.has_layouts {
            return None;
        }
        let layout = vk::ImageModifierInfo {
            modifier,
            ..Default::default()
        };
        let external = vk::ExternalImageFormatInfo {
            next: ptr::from_ref(&layout).cast(),
            ..Default::default()
        };
        let info = vk::ImageFormatInfo {
            next: ptr::from_ref(&external).cast(),
            format,
            tiling: TILING_MODIFIER,
            ..Default::default()
        };
        let mut found = vk::ExternalImageFormatProperties::default();
        let mut properties = vk::ImageFormatProperties {
            next: ptr::from_mut(&mut found).cast(),
            ..Default::default()
        };
        let result =
            unsafe { (self.instance.functions.image_format)(self.card, &info, &mut properties) };
        (result == 0 && found.features & FEATURE_IMPORTABLE != 0)
            .then_some(found.features & FEATURE_DEDICATED != 0)
    }

    fn open_image(&self, picture: &GbScreenPicture, file: OwnedFd) -> Result<Image, String> {
        let of = &self.functions;
        let format = match picture.format {
            FORMAT_XR24 | FORMAT_AR24 => FORMAT_BGRA,
            FORMAT_XB24 | FORMAT_AB24 => FORMAT_RGBA,
            other => {
                return Err(format!(
                    "pictures of the format {:?} cannot be read",
                    String::from_utf8_lossy(&other.to_le_bytes())
                ));
            }
        };
        let external = vk::ExternalMemoryImageCreateInfo::default();
        let plane = vk::Layout {
            offset: picture.offset.into(),
            row_pitch: picture.pitch.into(),
            ..Default::default()
        };
        let layout = vk::ImageModifierCreateInfo {
            next: ptr::from_ref(&external).cast(),
            modifier: picture.modifier,
            planes: &plane,
            ..Default::default()
        };
        let mut info = vk::ImageCreateInfo {
            format,
            extent: [picture.width, picture.height, 1],
            tiling: TILING_LINEAR,
            ..Default::default()
        };
        let is_own = self.takes_layout(format, picture.modifier);
        if is_own.is_some() {
            info.next = ptr::from_ref(&layout).cast();
            info.tiling = TILING_MODIFIER;
        } else if picture.modifier != 0 {
            return Err("the graphics driver does not know the layout of the picture".into());
        }
        let mut image = Image {
            memory_number: picture.memory,
            size: (picture.width, picture.height),
            image: 0,
            memory: 0,
        };
        let made = unsafe { (of.create_image)(self.device, &info, ptr::null(), &mut image.image) };
        done(made, "vkCreateImage")?;
        let bound = self.take_memory(&image, picture, file, is_own);
        match bound {
            Ok(memory) => {
                image.memory = memory;
                Ok(image)
            }
            Err(e) => {
                unsafe { (of.destroy_image)(self.device, image.image, ptr::null()) };
                Err(e)
            }
        }
    }

    fn take_memory(
        &self,
        image: &Image,
        picture: &GbScreenPicture,
        file: OwnedFd,
        is_own: Option<bool>,
    ) -> Result<Handle, String> {
        let of = &self.functions;
        if is_own.is_none() {
            let mut layout = vk::Layout::default();
            unsafe {
                (of.image_layout)(self.device, image.image, &[ASPECT_COLOR, 0, 0], &mut layout);
            }
            if (layout.offset, layout.row_pitch) != (picture.offset.into(), picture.pitch.into()) {
                return Err(format!(
                    "the graphics driver wants lines of {} bytes, the picture has {}",
                    layout.row_pitch, picture.pitch
                ));
            }
        }
        let mut file = File::from(file);
        let size = (file.seek(SeekFrom::End(0)))
            .map_err(|e| format!("the size of the picture's memory: {e}"))?;
        let mut needs = vk::Requirements::default();
        unsafe { (of.image_needs)(self.device, image.image, &mut needs) };
        if size < needs.size {
            return Err(format!(
                "the graphics driver wants {} bytes for the picture, its memory has {size}",
                needs.size
            ));
        }
        let kind = kind_of_memory(&self.kinds, needs.kinds, 0, MEMORY_ON_CARD)
            .ok_or("no memory of the graphics card fits the picture")?;
        let own = vk::MemoryDedicatedAllocateInfo {
            image: image.image,
            ..Default::default()
        };
        let import = vk::ImportMemoryFile {
            next: if is_own == Some(true) {
                ptr::from_ref(&own).cast()
            } else {
                ptr::null()
            },
            file: file.as_raw_fd(),
            ..Default::default()
        };
        let info = vk::MemoryAllocateInfo {
            next: ptr::from_ref(&import).cast(),
            size,
            kind_of_memory: kind,
            ..Default::default()
        };
        let mut memory = 0;
        let made = unsafe { (of.allocate)(self.device, &info, ptr::null(), &mut memory) };
        done(made, "vkAllocateMemory for the picture")?;
        let _ = file.into_raw_fd(); // it belongs to the memory now
        let bound = unsafe { (of.bind_image)(self.device, image.image, memory, 0) };
        if bound != 0 {
            unsafe { (of.free)(self.device, memory, ptr::null()) };
        }
        done(bound, "vkBindImageMemory").map(|()| memory)
    }

    fn copy_of(&mut self, size: usize) -> Result<Copy, String> {
        if let Some(copy) = self.copy.filter(|copy| copy.size == size) {
            return Ok(copy);
        }
        self.free_copy();
        let of = &self.functions;
        let mut copy = Copy {
            buffer: 0,
            memory: 0,
            pixels: ptr::null_mut(),
            size,
        };
        let info = vk::BufferCreateInfo {
            size: size as u64,
            ..Default::default()
        };
        let made = unsafe { (of.create_buffer)(self.device, &info, ptr::null(), &mut copy.buffer) };
        done(made, "vkCreateBuffer")?;
        let mut needs = vk::Requirements::default();
        unsafe { (of.buffer_needs)(self.device, copy.buffer, &mut needs) };
        let kind = kind_of_memory(&self.kinds, needs.kinds, MEMORY_VISIBLE, MEMORY_CACHED);
        let info = vk::MemoryAllocateInfo {
            size: needs.size,
            kind_of_memory: kind.unwrap_or_default(),
            ..Default::default()
        };
        // What is made up to a failure goes with `self.copy`; nothing is done with a memory of number 0.
        let result = unsafe {
            done(
                (of.allocate)(self.device, &info, ptr::null(), &mut copy.memory),
                "vkAllocateMemory for the copy",
            )
            .and_then(|()| {
                done(
                    (of.bind_buffer)(self.device, copy.buffer, copy.memory, 0),
                    "vkBindBufferMemory",
                )
            })
            .and_then(|()| {
                let mut pixels = ptr::null_mut();
                let mapped = (of.map)(self.device, copy.memory, 0, !0, 0, &mut pixels);
                copy.pixels = pixels.cast();
                done(mapped, "vkMapMemory")
            })
        };
        self.copy = Some(copy);
        if result.is_err() {
            self.free_copy();
        }
        result.map(|()| copy)
    }

    /// The pixels of a picture, line after line without a gap: blue, green, red and one byte that means nothing
    pub fn read(&mut self, picture: &GbScreenPicture, file: OwnedFd) -> Result<&[u8], String> {
        let size = (picture.width, picture.height);
        let known = self
            .images
            .iter()
            .position(|image| image.memory_number == picture.memory && image.size == size);
        let at = match known {
            Some(at) => at,
            None => {
                let image = self.open_image(picture, file)?;
                self.images.push(image);
                if self.images.len() > MOST_IMAGES {
                    self.forget_oldest();
                }
                self.images.len() - 1
            }
        };
        let bytes = picture.width as usize * picture.height as usize * BYTES_PER_PIXEL;
        let copy = self.copy_of(bytes)?;
        self.copy_image(self.images[at].image, copy, size)?;
        // SAFETY: the memory has this size, stays as long as `self`, and the card is done with it.
        let pixels = unsafe { std::slice::from_raw_parts_mut(copy.pixels, copy.size) };
        if matches!(picture.format, FORMAT_XB24 | FORMAT_AB24) {
            turn_colours(pixels);
        }
        Ok(pixels)
    }

    fn copy_image(
        &self,
        image: Handle,
        copy: Copy,
        (width, height): (u32, u32),
    ) -> Result<(), String> {
        let of = &self.functions;
        let commands = self.commands;
        let take = vk::ImageMemoryBarrier {
            to_access: ACCESS_READ,
            from_family: FAMILY_EXTERNAL,
            image,
            ..Default::default()
        };
        let give = vk::ImageMemoryBarrier {
            from_access: ACCESS_READ,
            to_family: FAMILY_EXTERNAL,
            image,
            ..Default::default()
        };
        let ready = vk::MemoryBarrier {
            from_access: ACCESS_WRITE,
            to_access: ACCESS_HOST_READ,
            ..Default::default()
        };
        let part = vk::ImageCopy {
            aspect: ASPECT_COLOR,
            layers: 1,
            extent: [width, height, 1],
            ..Default::default()
        };
        let none = ptr::null();
        unsafe {
            let begun = (of.begin)(commands, &vk::CommandBufferBeginInfo::default());
            done(begun, "vkBeginCommandBuffer")?;
            (of.barrier)(
                commands,
                STAGE_TOP,
                STAGE_COPY,
                0,
                0,
                ptr::null(),
                0,
                none,
                1,
                &take,
            );
            (of.copy)(commands, image, LAYOUT_GENERAL, copy.buffer, 1, &part);
            (of.barrier)(
                commands, STAGE_COPY, STAGE_HOST, 0, 1, &ready, 0, none, 1, &give,
            );
            done((of.end)(commands), "vkEndCommandBuffer")?;
            let info = vk::SubmitInfo {
                commands: &commands,
                ..Default::default()
            };
            done(
                (of.submit)(self.queue, 1, &info, self.fence),
                "vkQueueSubmit",
            )?;
            // The card still works on it after an error here, so nothing of it may go: that is one for the end of the program.
            let waited = (of.wait_fences)(self.device, 1, &self.fence, 1, 5 * A_SECOND);
            done(waited, "waiting for the copy of the picture")?;
            done(
                (of.reset_fences)(self.device, 1, &self.fence),
                "vkResetFences",
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// As the header of Vulkan has them for 64 bits
    #[test]
    fn structures_have_the_size_that_vulkan_knows() {
        assert_eq!(size_of::<vk::ApplicationInfo>(), 48);
        assert_eq!(size_of::<vk::InstanceCreateInfo>(), 64);
        assert_eq!(size_of::<vk::DeviceQueueCreateInfo>(), 40);
        assert_eq!(size_of::<vk::DeviceCreateInfo>(), 72);
        assert_eq!(size_of::<vk::SubmitInfo>(), 72);
        assert_eq!(size_of::<vk::MemoryAllocateInfo>(), 32);
        assert_eq!(size_of::<vk::BufferCreateInfo>(), 56);
        assert_eq!(size_of::<vk::ImageCreateInfo>(), 88);
        assert_eq!(size_of::<vk::ImageMemoryBarrier>(), 72);
        assert_eq!(size_of::<vk::ImageFormatProperties>(), 48);
        assert_eq!(size_of::<vk::ImageFormatInfo>(), 40);
        assert_eq!(size_of::<vk::ExternalImageFormatProperties>(), 32);
        assert_eq!(size_of::<vk::ImportMemoryFile>(), 24);
        assert_eq!(size_of::<vk::ImageModifierInfo>(), 40);
        assert_eq!(size_of::<vk::ImageModifierCreateInfo>(), 40);
        assert_eq!(size_of::<vk::MemoryKinds>(), 520);
        assert_eq!(size_of::<vk::ImageCopy>(), 56);
        assert_eq!(size_of::<vk::Extension>(), 260);
    }

    #[test]
    fn memory_has_what_is_needed_and_if_possible_what_is_wanted() {
        let mut all = vk::MemoryKinds {
            count: 3,
            ..Default::default()
        };
        all.kinds[0][0] = MEMORY_ON_CARD;
        all.kinds[1][0] = MEMORY_VISIBLE;
        all.kinds[2][0] = MEMORY_VISIBLE | MEMORY_CACHED;
        let find = |kinds, needed, wanted| kind_of_memory(&all, kinds, needed, wanted);
        assert_eq!(find(0b111, MEMORY_VISIBLE, MEMORY_CACHED), Some(2));
        assert_eq!(find(0b011, MEMORY_VISIBLE, MEMORY_CACHED), Some(1));
        assert_eq!(find(0b001, MEMORY_VISIBLE, MEMORY_CACHED), None);
        assert_eq!(find(0b110, 0, MEMORY_ON_CARD), Some(1));
    }

    #[test]
    fn red_and_blue_change_places() {
        let mut pixels = [1, 2, 3, 4, 5, 6, 7, 8];
        turn_colours(&mut pixels);
        assert_eq!(pixels, [3, 2, 1, 4, 7, 6, 5, 8]);
    }
}
