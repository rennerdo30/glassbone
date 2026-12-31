// SPDX-License-Identifier: GPL-2.0-only
//! How pictures get into a window: through the graphics part of Windows' kernel, as with every graphics driver.
//!
//! These are the calls behind the `D3DKMT` functions of `gdi32.dll`. Each `Screen` has a device of its own there: a device waits for all that was
//! asked of it, and nothing of the program's shall wait for a picture.

use super::program32;
use crate::runtime::in_windows;
use core::ffi::c_void;
use core::ptr;
use glassbone_pe::ImportSymbol;
use std::sync::OnceLock;

/// The number of a call of the kernel
#[derive(Clone, Copy)]
#[repr(transparent)]
struct Kernel(u32);

/// The functions of Windows that this driver calls
struct Windows {
    get_client_rect: unsafe extern "win64" fn(usize, *mut [i32; 4]) -> i32,
    get_dc: unsafe extern "win64" fn(usize) -> usize,
    release_dc: unsafe extern "win64" fn(usize, usize) -> i32,
    create_thread: unsafe extern "win64" fn(
        *const c_void,
        usize,
        unsafe extern "win64" fn(*mut c_void) -> u32,
        *mut c_void,
        u32,
        *mut u32,
    ) -> usize,
    close_handle: unsafe extern "win64" fn(usize) -> i32,
    open_adapter: Kernel,
    close_adapter: Kernel,
    create_device: Kernel,
    destroy_device: Kernel,
    create_context: Kernel,
    destroy_context: Kernel,
    create_paging_queue: Kernel,
    make_resident: Kernel,
    create_allocation: Kernel,
    destroy_allocation: Kernel,
    present: Kernel,
    wait_for_idle: Kernel,
    wait_for_vertical_blank: Kernel,
}

/// UNICODE_STRING, and ANSI_STRING with bytes
#[repr(C)]
struct Text<T> {
    length: u16,
    room: u16,
    at: *const T,
}

impl<T> Text<T> {
    fn new(text: &[T]) -> Self {
        let length = size_of_val(text) as u16;
        Self {
            length,
            room: length,
            at: text.as_ptr(),
        }
    }
}

/// Finds a function as programs do. This works with every name, wherever Windows keeps the function today.
fn function(library: &str, name: &str) -> Option<usize> {
    type Load =
        unsafe extern "win64" fn(*const u16, *const u32, *const Text<u16>, *mut usize) -> i32;
    type Find = unsafe extern "win64" fn(usize, *const Text<u8>, u32, *mut usize) -> i32;
    let of_ntdll = |name| {
        crate::find_export_in_loaded("ntdll.dll", ImportSymbol::Name(name), 0).map(|at| at as usize)
    };
    let load: Load = unsafe { core::mem::transmute(of_ntdll("LdrLoadDll")?) };
    let find: Find = unsafe { core::mem::transmute(of_ntdll("LdrGetProcedureAddress")?) };
    let library: Vec<u16> = library.encode_utf16().collect();
    let library = Text::new(&library);
    let name = Text::new(name.as_bytes());
    let (mut module, mut at) = (0, 0);
    let status = in_windows(|| unsafe {
        match load(ptr::null(), ptr::null(), &library, &mut module) {
            failed if failed < 0 => failed,
            _ => find(module, &name, 0, &mut at),
        }
    });
    (status >= 0 && at != 0).then_some(at)
}

/// # Safety
/// `T` is the type of a pointer to this function.
unsafe fn typed<T: Copy>(at: usize) -> T {
    const { assert!(size_of::<T>() == size_of::<usize>()) };
    unsafe { core::mem::transmute_copy(&at) }
}

fn windows() -> Option<&'static Windows> {
    static WINDOWS: OnceLock<Option<Windows>> = OnceLock::new();
    let find = || unsafe {
        let number_of = crate::graphics_calls()?;
        let kernel = |name: &str| number_of(&format!("NtGdiDdDDI{name}")).map(Kernel);
        let [
            get_client_rect,
            get_dc,
            release_dc,
            create_thread,
            close_handle,
        ] = match program32::active() {
            true => program32::functions_for_windows()?,
            false => [
                function("user32.dll", "GetClientRect")?,
                function("user32.dll", "GetDC")?,
                function("user32.dll", "ReleaseDC")?,
                function("kernel32.dll", "CreateThread")?,
                function("kernel32.dll", "CloseHandle")?,
            ],
        };
        Some(Windows {
            get_client_rect: typed(get_client_rect),
            get_dc: typed(get_dc),
            release_dc: typed(release_dc),
            create_thread: typed(create_thread),
            close_handle: typed(close_handle),
            open_adapter: kernel("OpenAdapterFromHdc")?,
            close_adapter: kernel("CloseAdapter")?,
            create_device: kernel("CreateDevice")?,
            destroy_device: kernel("DestroyDevice")?,
            create_context: kernel("CreateContext")?,
            destroy_context: kernel("DestroyContext")?,
            create_paging_queue: kernel("CreatePagingQueue")?,
            make_resident: kernel("MakeResident")?,
            create_allocation: kernel("CreateAllocation")?,
            destroy_allocation: kernel("DestroyAllocation")?,
            present: kernel("Present")?,
            wait_for_idle: kernel("WaitForIdle")?,
            wait_for_vertical_blank: kernel("WaitForVerticalBlankEvent")?,
        })
    };
    WINDOWS.get_or_init(find).as_ref()
}

/// The inner size of a window. None: there is no such window.
pub fn client_size(window: usize) -> Option<(u32, u32)> {
    let get = windows()?.get_client_rect;
    let mut area = [0; 4];
    let there = in_windows(|| unsafe { get(window, &mut area) }) != 0;
    there.then_some((area[2].max(0) as u32, area[3].max(0) as u32))
}

/// A thread of Windows, because it calls functions of Windows
///
/// # Safety
/// `start` gets `argument` and may use it.
pub unsafe fn start_thread(
    start: unsafe extern "win64" fn(*mut c_void) -> u32,
    argument: *mut c_void,
) -> bool {
    let Some(windows) = windows() else {
        return false;
    };
    in_windows(|| unsafe {
        let thread = (windows.create_thread)(ptr::null(), 0, start, argument, 0, ptr::null_mut());
        thread != 0 && (windows.close_handle)(thread) != 0
    })
}

/// D3DKMT_OPENADAPTERFROMHDC
#[repr(C)]
#[derive(Default)]
struct OpenAdapter {
    dc: usize,
    adapter: u32,
    luid: [u32; 2],
    source: u32,
}

/// D3DKMT_CREATEDEVICE
#[repr(C)]
#[derive(Default)]
struct CreateDevice {
    adapter: usize,
    flags: u32,
    device: u32,
    of_older_drivers: [usize; 6],
}

/// D3DKMT_CREATECONTEXT
#[repr(C)]
#[derive(Default)]
struct CreateContext {
    device: u32,
    node: u32,
    engines: u32,
    flags: u32,
    private: usize,
    private_size: u32,
    /// Who uses it, for the tools of Windows
    client: u32,
    context: u32,
    of_older_drivers: [usize; 7],
}
const CLIENT_VULKAN: u32 = 4;

/// D3DKMT_CREATEPAGINGQUEUE
#[repr(C)]
#[derive(Default)]
struct CreatePagingQueue {
    device: u32,
    priority: i32,
    queue: u32,
    fence: u32,
    fence_value: usize,
    adapter: u32,
}

/// D3DDDI_MAKERESIDENT
#[repr(C)]
#[derive(Default)]
struct MakeResident {
    queue: u32,
    count: u32,
    allocations: usize,
    priorities: usize,
    flags: u32,
    fence: u64,
    to_trim: u64,
}

/// D3DDDI_ALLOCATIONINFO
#[repr(C)]
#[derive(Default)]
struct AllocationInfo {
    allocation: u32,
    system_memory: usize,
    private: usize,
    private_size: u32,
    source: u32,
    flags: u32,
}

/// D3DKMT_CREATEALLOCATION
#[repr(C)]
#[derive(Default)]
struct CreateAllocation {
    device: u32,
    resource: u32,
    share: u32,
    runtime: [usize; 2],
    private: usize,
    private_size: u32,
    count: u32,
    info: usize,
    flags: u32,
    runtime_resource: usize,
}

/// D3DKMT_DESTROYALLOCATION
#[repr(C)]
#[derive(Default)]
struct DestroyAllocation {
    device: u32,
    resource: u32,
    list: usize,
    count: u32,
}

/// D3DKMT_WAITFORVERTICALBLANKEVENT
#[repr(C)]
#[derive(Default)]
struct WaitForVerticalBlank {
    adapter: u32,
    device: u32,
    source: u32,
}

/// D3DKMT_PRESENT
#[repr(C)]
struct Present {
    context: u32,
    window: usize,
    source: u32,
    from: u32,
    to: u32,
    color: u32,
    to_area: [i32; 4],
    from_area: [i32; 4],
    part_count: u32,
    parts: usize,
    count: u32,
    interval: u32,
    flags: u32,
    other_contexts: [u32; 65],
    limit: usize,
    token: Token,
    regions: usize,
    for_whole_screens: [u64; 5],
    for_the_desktop: u32,
}

/// D3DKMT_PRESENTHISTORYTOKEN with a D3DKMT_BLTMODEL_PRESENTHISTORYTOKEN: what the desktop manager gets to know
#[repr(C)]
struct Token {
    model: u32,
    size: u32,
    binding: u64,
    surfaces: [u64; 2],
    window: u64,
    changed_parts: [u64; 130],
}
const MODEL_REDIRECTED_BLT: u32 = 3;

const BLT: u32 = 0x1;
const FROM_AREA_VALID: u32 = 0x80;
const COUNT_VALID: u32 = 0x1000;
/// The desktop manager puts the picture on the screen with the rest of the desktop.
const REDIRECTED_BLT: u32 = 0x1_0000;
const NO_SOURCE: u32 = u32::MAX;

/// What Glassbone's kernel driver wants to know about memory of Linux: `struct private_data` in nt_wddm_linux.c
#[repr(C)]
#[derive(Default)]
struct LinuxMemory {
    target: u32,
    format: u32,
    bind: u32,
    size: [u32; 2],
    depth: u32,
    layers: u32,
    last_level: u32,
    samples: u32,
    flags: u32,
    bytes: u64,
    blob: u64,
    blob_memory: u32,
    blob_flags: u32,
    pitch: u32,
    offset: u32,
    magic: u32,
    file: i32,
}
const LINUX_MEMORY: u32 = 0x4D4C_4247; // "GBLM"
const TEXTURE: u32 = 2;
/// The kernel driver reads the picture itself.
const IS_SHOWN: u32 = 0x80;

/// The order of the colours in a picture, as the kernel driver names it
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Pixels {
    Bgra8 = 1,
    Rgb10A2 = 8,
    Rgba8 = 67,
}

/// Where pictures are shown
pub struct Screen {
    windows: &'static Windows,
    adapter: u32,
    device: u32,
    context: u32,
    /// Drivers of the models before WDDM 2.0 have none and need none.
    paging: u32,
    /// Of the outputs of the graphics card
    source: u32,
}

/// Calls the kernel as the libraries of Windows do it. The first such call of a thread makes it a thread with windows, and for that
/// the kernel calls back.
#[unsafe(naked)]
unsafe extern "win64" fn call_kernel(question: *mut c_void, number: Kernel) -> i32 {
    core::arch::naked_asm!("mov r10, rcx", "mov eax, edx", "syscall", "ret")
}

fn ask<T>(call: Kernel, question: &mut T) -> Result<(), i32> {
    let question = ptr::from_mut(question).cast();
    match in_windows(|| unsafe { call_kernel(question, call) }) {
        failed if failed < 0 => Err(failed),
        _ => Ok(()),
    }
}

/// A picture was refused because nobody would see it: the window is covered, or the desktop does not know it yet.
pub fn cannot_be_seen(error: i32) -> bool {
    const PRESENT_OCCLUDED: u32 = 0xC01E_0006;
    const PRESENT_DENIED: u32 = 0xC01E_0007;
    matches!(error as u32, PRESENT_OCCLUDED | PRESENT_DENIED)
}

/// Windows took all devices away because the graphics card did not answer for two seconds.
pub fn is_gone(error: i32) -> bool {
    const DEVICE_REMOVED: u32 = 0xC000_02B6;
    error as u32 == DEVICE_REMOVED
}

impl Screen {
    pub fn open() -> Result<Self, i32> {
        const NOT_FOUND: i32 = 0xC000_0225_u32 as i32;
        let windows = windows().ok_or(NOT_FOUND)?;
        let dc = in_windows(|| unsafe { (windows.get_dc)(0) });
        let mut opened = OpenAdapter {
            dc,
            ..Default::default()
        };
        let result = ask(windows.open_adapter, &mut opened);
        in_windows(|| unsafe { (windows.release_dc)(0, dc) });
        result?;
        // From here on, `drop` takes back what there is.
        let mut screen = Self {
            windows,
            adapter: opened.adapter,
            device: 0,
            context: 0,
            paging: 0,
            source: opened.source,
        };
        let mut device = CreateDevice {
            adapter: screen.adapter as usize,
            ..Default::default()
        };
        ask(windows.create_device, &mut device)?;
        screen.device = device.device;
        let mut context = CreateContext {
            device: screen.device,
            engines: 1,
            client: CLIENT_VULKAN,
            ..Default::default()
        };
        ask(windows.create_context, &mut context)?;
        screen.context = context.context;
        let mut paging = CreatePagingQueue {
            device: screen.device,
            ..Default::default()
        };
        if ask(windows.create_paging_queue, &mut paging).is_ok() {
            screen.paging = paging.queue;
        }
        Ok(screen)
    }

    /// Makes a picture in memory of Linux known to Windows. The file may be closed afterwards.
    pub fn add_picture(
        &self,
        file: i32,
        bytes: u64,
        size: (u32, u32),
        pitch: u32,
        pixels: Pixels,
    ) -> Result<u32, i32> {
        let memory = LinuxMemory {
            target: TEXTURE,
            format: pixels as u32,
            bind: IS_SHOWN,
            size: [size.0, size.1],
            depth: 1,
            layers: 1,
            bytes,
            pitch,
            magic: LINUX_MEMORY,
            file,
            ..Default::default()
        };
        let mut info = AllocationInfo {
            private: ptr::from_ref(&memory) as usize,
            private_size: size_of::<LinuxMemory>() as u32,
            ..Default::default()
        };
        let mut create = CreateAllocation {
            device: self.device,
            count: 1,
            info: ptr::from_mut(&mut info) as usize,
            ..Default::default()
        };
        ask(self.windows.create_allocation, &mut create)?;
        let picture = info.allocation;
        if self.paging == 0 {
            return Ok(picture);
        }
        // The memory is where it is, but Windows shows only what somebody asked to have there.
        let mut resident = MakeResident {
            queue: self.paging,
            count: 1,
            allocations: ptr::from_ref(&picture) as usize,
            ..Default::default()
        };
        ask(self.windows.make_resident, &mut resident)
            .map(|()| picture)
            .inspect_err(|_| self.remove_picture(picture))
    }

    pub fn remove_picture(&self, picture: u32) {
        let mut destroy = DestroyAllocation {
            device: self.device,
            list: ptr::from_ref(&picture) as usize,
            count: 1,
            ..Default::default()
        };
        let _ = ask(self.windows.destroy_allocation, &mut destroy);
    }

    pub fn wait_for_vertical_blank(&self) {
        let mut wait = WaitForVerticalBlank {
            adapter: self.adapter,
            device: self.device,
            source: self.source,
        };
        let _ = ask(self.windows.wait_for_vertical_blank, &mut wait);
    }

    /// Shows a picture in a window. Afterwards nobody reads it any more.
    pub fn show(
        &self,
        picture: u32,
        window: usize,
        size: (u32, u32),
        count: u32,
    ) -> Result<(), i32> {
        let area = [0, 0, size.0 as i32, size.1 as i32];
        let mut present = Present {
            context: self.context,
            window,
            source: NO_SOURCE,
            from: picture,
            to: 0,
            color: 0,
            to_area: [0; 4],
            from_area: area,
            part_count: 1,
            parts: ptr::from_ref(&area) as usize,
            count,
            interval: 0,
            flags: BLT | FROM_AREA_VALID | COUNT_VALID | REDIRECTED_BLT,
            other_contexts: [0; 65],
            limit: 0,
            token: Token {
                model: MODEL_REDIRECTED_BLT,
                size: 0,
                binding: 0,
                surfaces: [0; 2],
                window: window as u64,
                changed_parts: [0; 130],
            },
            regions: 0,
            for_whole_screens: [0; 5],
            for_the_desktop: 1,
        };
        ask(self.windows.present, &mut present)?;
        ask(self.windows.wait_for_idle, &mut [self.device, 0])
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        for (close, object) in [
            (self.windows.destroy_context, self.context),
            (self.windows.destroy_device, self.device), // with its paging queue
            (self.windows.close_adapter, self.adapter),
        ] {
            if object != 0 {
                let _ = ask(close, &mut [object, 0]);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::offset_of;

    /// Compared with d3dkmthk.h
    #[test]
    fn structures_have_the_sizes_of_windows() {
        assert_eq!(size_of::<OpenAdapter>(), 24);
        assert_eq!(size_of::<CreateDevice>(), 64);
        assert_eq!(size_of::<CreateContext>(), 96);
        assert_eq!(offset_of!(CreateContext, context), 32);
        assert_eq!(size_of::<CreatePagingQueue>(), 32);
        assert_eq!(size_of::<MakeResident>(), 48);
        assert_eq!(size_of::<AllocationInfo>(), 40);
        assert_eq!(size_of::<CreateAllocation>(), 72);
        assert_eq!(offset_of!(CreateAllocation, info), 48);
        assert_eq!(size_of::<DestroyAllocation>(), 24);
        assert_eq!(size_of::<WaitForVerticalBlank>(), 12);
        assert_eq!(size_of::<Present>(), 1496);
        assert_eq!(offset_of!(Present, to_area), 32);
        assert_eq!(offset_of!(Present, parts), 72);
        assert_eq!(offset_of!(Present, flags), 88);
        assert_eq!(offset_of!(Present, token), 360);
        assert_eq!(offset_of!(Token, window), 32);
        assert_eq!(size_of::<Token>(), 1080);
        assert_eq!(offset_of!(Present, for_the_desktop), 1488);
        assert_eq!(size_of::<LinuxMemory>(), 80);
        assert_eq!(offset_of!(LinuxMemory, magic), 72);
    }
}
