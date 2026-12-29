//! Views of images. The kernel makes the sections and has one layout of every image that all programs share. A view of it
//! in this program is mapped here, and the kernel gets to know it. All other views are the kernel's work alone.

use super::services::{Args, ask_kernel};
use super::*;
use crate::image_layout::{self, ImageLayout};
use crate::runtime::{PROT_READ, PROT_WRITE, munmap};
use glassbone_pe::PeMeta;

const PAGE: usize = 4096;
const STATUS_CONFLICTING_ADDRESSES: i32 = 0xC000_0018u32 as i32;
const STATUS_NOT_MAPPED_VIEW: i32 = 0xC000_0019u32 as i32;
const STATUS_INVALID_IMAGE_FORMAT: i32 = 0xC000_007Bu32 as i32;
const STATUS_IMAGE_NOT_AT_BASE: i32 = 0x4000_0003;
const STATUS_IMAGE_MACHINE_TYPE_MISMATCH: i32 = 0x4000_000E;

fn is_own_process(handle: u64) -> bool {
    handle == u64::MAX
}

fn word(address: u64) -> Result<usize, i32> {
    creation::read::<8>(address).map(usize::from_le_bytes)
}

/// `NtMapViewOfSection` or, with `extended`, `NtMapViewOfSectionEx`
pub fn map(args: &Args, extended: bool) -> i32 {
    // Section, process, base address, ZeroBits, commit, offset, size, inherit, type, protection
    let (zero_bits, size, protection) = if extended {
        (0, args[4], args[6])
    } else {
        (args[3], args[6], args[9])
    };
    let service = if extended {
        "NtMapViewOfSectionEx"
    } else {
        "NtMapViewOfSection"
    };
    if !is_own_process(args[1]) {
        return ask_kernel(service, args);
    }
    match ImageLayout::of_section(args[0], protection as u32) {
        Err(status) => return status,
        Ok(Some((layout, path))) => {
            return map_image(&layout, &path, zero_bits != 0, args[2], size);
        }
        Ok(None) => {}
    }
    let Ok(wanted) = word(args[2]) else {
        return ask_kernel(service, args);
    };
    let status = ask_kernel(service, args);
    if status == STATUS_SUCCESS
        && wanted != 0
        && let (Ok(mapped), Ok(length)) = (word(args[2]), word(size))
        && mapped == wanted
    {
        // The view has taken the place of a reservation.
        crate::runtime::untrack_vm_range(mapped, length);
    }
    status
}

/// Where a layout goes: at the address that all programs use, or where a 32-bit pointer reaches it
fn place(layout: &ImageLayout, meta: &PeMeta, low: bool) -> Option<*mut c_void> {
    if meta.is_pe32 || layout.is_low() {
        layout.map_at_base().or_else(|| layout.map_low())
    } else if low {
        layout.map_low()
    } else {
        layout.map()
    }
}

/// The image at its place, with the protection its sections ask for. `Some` in the first part: the code of the 32-bit
/// `d3d9.dll`, see [`is_wow64_d3d9_runtime_code`].
struct View {
    base: usize,
    size: usize,
}

impl View {
    fn bytes(&self, image_size: usize) -> &[u8] {
        unsafe { core::slice::from_raw_parts(self.base as *const u8, image_size) }
    }

    /// Makes the pages writable; what is written belongs to this program only.
    fn bytes_to_change(&mut self, image_size: usize) -> Option<&mut [u8]> {
        let ok = unsafe {
            crate::runtime::mprotect(self.base as *mut c_void, self.size, PROT_READ | PROT_WRITE)
        } == 0;
        ok.then(|| unsafe { core::slice::from_raw_parts_mut(self.base as *mut u8, image_size) })
    }
}

fn prepare(view: &mut View, meta: &PeMeta, path: &str) -> Result<(), i32> {
    let name = path.rsplit('\\').next().unwrap_or_default();
    let size = meta.size_of_image as usize;
    // As the NT kernel does it: the image is relocated, and its header names the new base.
    if meta.is_pe32 && view.base as u64 != meta.preferred_base {
        const IMAGE_BASE32: usize = 0x34; // from the start of the PE header
        const PE_HEADER_AT: usize = 0x3C;
        let base = view.base;
        let image = view.bytes_to_change(size).ok_or(STATUS_ACCESS_DENIED)?;
        let _ = glassbone_pe::apply_relocations(image, meta, base as u64);
        let header =
            u32::from_le_bytes(image[PE_HEADER_AT..PE_HEADER_AT + 4].try_into().unwrap()) as usize;
        if let Some(field) = image.get_mut(header + IMAGE_BASE32..header + IMAGE_BASE32 + 4) {
            field.copy_from_slice(&(base as u32).to_le_bytes());
        }
    }
    // The display drivers that this loader generates call it back at addresses of this program.
    if crate::d3dkmt::is_generated_driver(name) {
        let image = view.bytes_to_change(size).ok_or(STATUS_ACCESS_DENIED)?;
        crate::d3dkmt::bind_generated_driver(&name.to_ascii_lowercase(), image)?;
    }
    if !meta.is_pe32 && name.eq_ignore_ascii_case("win32u.dll") {
        crate::scan_syscall_stubs("win32u.dll", view.bytes(size), meta);
    }
    let access = image_layout::page_access(view.bytes(size), meta, view.size / PAGE)
        .ok_or(STATUS_INVALID_IMAGE_FORMAT)?;
    if image_layout::protect(view.base, &access) {
        Ok(())
    } else {
        Err(STATUS_ACCESS_DENIED)
    }
}

/// Where the code of the 32-bit d3d9.dll is
fn runtime_code(view: &View, meta: &PeMeta, path: &str) -> Vec<(usize, std::ops::Range<usize>)> {
    let mut code = Vec::new();
    if !meta.is_pe32 || !is_wow64_d3d9_image(path) {
        return code;
    }
    let changes = glassbone_pe::PE_SCN_MEM_EXECUTE | glassbone_pe::PE_SCN_MEM_WRITE;
    let _ = glassbone_pe::for_each_section(view.bytes(meta.size_of_image as usize), meta, |s| {
        if s.characteristics & changes != glassbone_pe::PE_SCN_MEM_EXECUTE
            || s.virtual_address >= meta.size_of_image
        {
            return;
        }
        let size = if s.virtual_size != 0 {
            s.virtual_size
        } else {
            s.raw_size
        };
        let start = view.base + s.virtual_address as usize;
        let length = size
            .min(s.raw_size)
            .min(meta.size_of_image - s.virtual_address) as usize;
        code.push((view.base, start..start + length));
    });
    code
}

fn map_image(layout: &ImageLayout, path: &str, low: bool, base_at: u64, size_at: u64) -> i32 {
    let _mapping = crate::runtime::mapping_guard();
    let Some(Some(meta)) = layout.inspect(|image| glassbone_pe::validate_any(image).ok()) else {
        return STATUS_INVALID_IMAGE_FORMAT;
    };
    if meta.size_of_image == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let (Ok(_), Ok(old_size)) = (word(base_at), word(size_at)) else {
        return STATUS_ACCESS_VIOLATION;
    };
    let Some(mapped) = place(layout, &meta, low) else {
        return STATUS_ACCESS_DENIED;
    };
    // Only the pages of the image belong to the view, not the rest of its 64 KB.
    let mut view = View {
        base: mapped as usize,
        size: (meta.size_of_image as usize).next_multiple_of(PAGE),
    };
    let cookie = match prepare(&mut view, &meta, path)
        .and_then(|()| publish_image(view.base as u64, meta.size_of_image, path))
    {
        Ok(cookie) => cookie,
        Err(status) => {
            unsafe { munmap(mapped, view.size) };
            return status;
        }
    };
    let told = creation::write(size_at, &view.size.to_le_bytes()).and_then(|()| {
        creation::write(base_at, &view.base.to_le_bytes()).inspect_err(|_| {
            let _ = creation::write(size_at, &old_size.to_le_bytes());
        })
    });
    if let Err(status) = told {
        if release_image(view.base, view.base, meta.size_of_image as usize, cookie) {
            unsafe { munmap(mapped, view.size) };
        }
        return status;
    }
    let code = runtime_code(&view, &meta, path);
    with_program(|p| {
        p.record_image(Image {
            base: view.base,
            size: meta.size_of_image as usize,
            path: path.to_string(),
            cookie: Some(cookie),
        });
        p.wow64_d3d9_code.extend(code);
    });
    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        eprintln!(
            "[gbexec-nt] MappedImage('{}' @ {:#x}, pref={:#x}, size={:#x})",
            path.rsplit('\\').next().unwrap_or_default(),
            view.base,
            meta.preferred_base,
            view.size
        );
    }
    if meta.is_pe32 && WOW64_MODE.load(Ordering::Relaxed) == 0 {
        STATUS_IMAGE_MACHINE_TYPE_MISMATCH
    } else if !meta.is_pe32 && view.base as u64 != meta.preferred_base {
        STATUS_IMAGE_NOT_AT_BASE
    } else {
        STATUS_SUCCESS
    }
}

fn release_image(address: usize, base: usize, size: usize, cookie: u64) -> bool {
    let Ok(image_size) = u32::try_from(size) else {
        return false;
    };
    let request = glassbone_uapi::GbReleaseImage {
        address: address as u64,
        image_base: base as u64,
        cookie,
        image_size,
        flags: 0,
    };
    let fd = GB_FD.load(Ordering::Acquire);
    fd >= 0 && unsafe { ioctl(fd, glassbone_uapi::GLASSBONE_IOC_RELEASE_IMAGE, &request) } == 0
}

/// `NtUnmapViewOfSection` or, with `extended`, `NtUnmapViewOfSectionEx`
pub fn unmap(args: &Args, extended: bool) -> i32 {
    const UNMAP_TRANSIENT_BOOST: u32 = 1;
    const PRESERVE_PLACEHOLDER: u32 = 2;
    let service = if extended {
        "NtUnmapViewOfSectionEx"
    } else {
        "NtUnmapViewOfSection"
    };
    let address = args[1] as usize;
    if !is_own_process(args[0]) {
        return ask_kernel(service, args);
    }
    let _mapping = crate::runtime::mapping_guard();
    let Some((base, size, cookie)) = with_program(|p| {
        p.images
            .iter()
            .find(|image| image.cookie.is_some() && image.holds(address))
            .map(|image| (image.base, image.size, image.cookie.unwrap_or_default()))
    }) else {
        return ask_kernel(service, args);
    };
    let flags = if extended { args[2] as u32 } else { 0 };
    if flags & !(UNMAP_TRANSIENT_BOOST | PRESERVE_PLACEHOLDER) != 0
        || flags & PRESERVE_PLACEHOLDER != 0
    {
        return STATUS_INVALID_PARAMETER;
    }
    let released = release_image(address, base, size, cookie);
    with_program(|p| p.forget_image(base));
    if !released {
        // Something else is there already. It must not be unmapped with what the loader knows about the image.
        return STATUS_NOT_MAPPED_VIEW;
    }
    if unsafe { munmap(base as *mut c_void, size.next_multiple_of(PAGE)) } != 0 {
        return STATUS_UNSUCCESSFUL;
    }
    crate::runtime::untrack_vm_range(base, size);
    STATUS_SUCCESS
}

/// The kernel gets what the loader has mapped. It checks the live image, watches it go away, and decides whether a query
/// may call it an image.
pub(super) fn image_descriptor(
    base: u64,
    size: u32,
    name: &str,
) -> Result<glassbone_uapi::GbRegisterImage, i32> {
    let mut desc = glassbone_uapi::GbRegisterImage {
        image_base: base,
        image_size: size,
        flags: 0,
        image_path: [0; glassbone_uapi::GLASSBONE_MAX_WIN_PATH],
    };
    if name.is_empty() || name.len() >= desc.image_path.len() || name.as_bytes().contains(&0) {
        return Err(STATUS_INVALID_PARAMETER);
    }
    copy_str_to_fixed(&mut desc.image_path, name);
    Ok(desc)
}

fn publish_image(base: u64, size: u32, name: &str) -> Result<u64, i32> {
    let mut desc = glassbone_uapi::GbRegisterImageGuarded {
        image: image_descriptor(base, size, name)?,
        cookie: 0,
    };
    let fd = GB_FD.load(Ordering::Acquire);
    if unsafe {
        ioctl(
            fd,
            glassbone_uapi::GLASSBONE_IOC_REGISTER_IMAGE_GUARDED,
            &mut desc,
        )
    } != 0
    {
        let error = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or_default();
        if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
            eprintln!("[gbexec-vm] PE registration size={size} failed errno={error}");
        }
        return Err(match error {
            1 | 13 => STATUS_ACCESS_DENIED,
            8 => STATUS_INVALID_IMAGE_FORMAT,
            12 | 28 => STATUS_INSUFFICIENT_RESOURCES,
            17 => STATUS_CONFLICTING_ADDRESSES,
            25 | 95 => STATUS_NOT_IMPLEMENTED,
            _ => STATUS_UNSUCCESSFUL,
        });
    }
    if desc.cookie == 0 {
        return Err(STATUS_UNSUCCESSFUL);
    }
    Ok(desc.cookie)
}
