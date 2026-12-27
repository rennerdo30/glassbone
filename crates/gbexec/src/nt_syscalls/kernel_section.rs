//! Kernel Section objects and mapped views served by `glassbone.ko`
//! (docs/KERNEL.md, stage K7a).
//!
//! Anonymous and named pagefile-backed sections live as real `Section` Object
//! Manager objects in `glassbone.ko` (`GB_HANDLE_KIND_KERNEL`), backed by
//! kernel shmem (`shmem_file_setup`) with zero `/dev/shm/gb_ntsec_*` files and
//! automatic unlink when the last handle closes. Image sections of 64-bit
//! programs are kernel objects as well, but `gbexec` maps them itself, from the
//! layout that all programs share. 32-bit images, the display drivers it
//! generates and the WoW64 sections (`KnownDlls32`) are still its own.

use super::{
    NtObject, ObjectAttributes, STATUS_NOT_SUPPORTED, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS,
    UnicodeString, kernel_sync, read_obj_attr_path, with_nt,
};
use crate::image_layout::ImageLayout;
use crate::runtime::{kernel_service, kernel_service_call};
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};

const SEC_IMAGE: u32 = 0x0100_0000;
const STATUS_NOT_IMPLEMENTED: i32 = 0xC000_0002u32 as i32;

/// Whether the running kernel exposes the K7a Section system services.
pub fn is_available() -> bool {
    kernel_service("NtCreateSection").is_some()
}

fn call_kernel(name: &str, args: &[u64; 11]) -> Option<i32> {
    let id = kernel_service(name)?;
    Some(kernel_service_call(id, args))
}

/// Resolves an `OBJECT_ATTRIBUTES` whose `RootDirectory` is a legacy `gbexec`
/// `NamedDirectory` handle into a combined full NT path so `glassbone.ko` sees
/// the canonical path (e.g. `\BaseNamedObjects\Name`) while preserving `Attributes`.
fn call_with_resolved_oa(name: &str, args: &[u64; 11], oa_idx: usize) -> Option<i32> {
    let oa_ptr = args[oa_idx] as *const ObjectAttributes;
    if oa_ptr.is_null() {
        return call_kernel(name, args);
    }
    let (root_h, raw) = read_obj_attr_path(oa_ptr);
    if root_h == 0 || raw.is_empty() || raw.starts_with('\\') {
        return call_kernel(name, args);
    }
    let dir_opt = with_nt(|st| match st.handles.get(&root_h) {
        Some(NtObject::NamedDirectory(s)) if !s.is_empty() => Some(s.clone()),
        _ => None,
    });
    let Some(dir) = dir_opt else {
        return call_kernel(name, args);
    };

    let full = format!("{}\\{}", dir.trim_end_matches('\\'), raw);
    let wide: Vec<u16> = full.encode_utf16().collect();
    let us = UnicodeString {
        length: (wide.len() * 2) as u16,
        maximum_length: (wide.len() * 2) as u16,
        _pad: 0,
        buffer: wide.as_ptr(),
    };
    let orig_oa = unsafe { ptr::read_unaligned(oa_ptr) };
    let new_oa = ObjectAttributes {
        length: orig_oa.length,
        _pad0: 0,
        root_directory: 0,
        object_name: &us as *const UnicodeString,
        attributes: orig_oa.attributes,
        _pad1: 0,
        security_descriptor: orig_oa.security_descriptor,
        security_qos: orig_oa.security_qos,
    };
    let mut patched = *args;
    patched[oa_idx] = (&new_oa as *const ObjectAttributes) as u64;
    call_kernel(name, &patched)
}

/// Makes an image section in the kernel, so that the program can pass it on to others.
pub fn create_image(args: &[u64; 11]) -> Option<i32> {
    let mut plain = [0u64; 11];
    plain[..7].copy_from_slice(&args[..7]);
    call_kernel("NtCreateSection", &plain).filter(|st| *st != STATUS_NOT_SUPPORTED)
}

/// Dispatches Stage K7a Section system calls to `glassbone.ko`.
pub fn try_dispatch(name: &str, args: &[u64; 11]) -> Option<i32> {
    if name == "NtQueryVirtualMemory" {
        return Some(call_kernel(name, args).unwrap_or(STATUS_NOT_IMPLEMENTED));
    }
    if !is_available() {
        return None;
    }
    match name {
        "NtCreateSection" | "NtCreateSectionEx" => {
            let alloc_attrs = args[5] as u32;
            let file_h = args[6];
            let mut own_error = false;
            if crate::runtime::TRACE_SYSCALLS.load(core::sync::atomic::Ordering::Relaxed) != 0 {
                let oa_ptr = args[2] as *const ObjectAttributes;
                let (root_h, raw) = if !oa_ptr.is_null() {
                    read_obj_attr_path(oa_ptr)
                } else {
                    (0, String::new())
                };
                eprintln!(
                    "[gbexec-sec] {name} protection={:#x} attributes={alloc_attrs:#x} file={file_h:#x} root={root_h:#x} name='{raw}'",
                    args[4]
                );
                own_error = raw.contains(WINRT_ERROR);
            }
            // PE image sections stay on gbexec's PE loader; legacy gbexec File handles
            // fall back while kernel File handles (K7b) and pagefile sections run in kernel.
            if (alloc_attrs & SEC_IMAGE) != 0
                || (file_h != 0 && !kernel_sync::is_kernel_handle(file_h))
            {
                return None;
            }
            let st = call_with_resolved_oa(name, args, 2)?;
            if st == STATUS_NOT_IMPLEMENTED {
                return None;
            }
            if own_error && st == STATUS_SUCCESS {
                OWN_ERROR.store(unsafe { *(args[0] as *const u64) }, Ordering::Relaxed);
            }
            Some(st)
        }
        "NtOpenSection" => {
            let oa_ptr = args[2] as *const ObjectAttributes;
            if !oa_ptr.is_null() {
                let (root_h, raw) = read_obj_attr_path(oa_ptr);
                let lower = raw.to_ascii_lowercase();
                let root_lower = with_nt(|st| match st.handles.get(&root_h) {
                    Some(NtObject::NamedDirectory(s)) => s.to_ascii_lowercase(),
                    _ => String::new(),
                });
                // Pre-boot/WoW64 special sections handled in gbexec until real smss/csrss.
                if root_lower.contains("knowndlls32") || lower.starts_with("\\knowndlls32\\") {
                    return None;
                }
            }
            let st = call_with_resolved_oa(name, args, 2)?;
            if crate::runtime::TRACE_SYSCALLS.load(core::sync::atomic::Ordering::Relaxed) != 0 {
                let (root_h, raw) = if !oa_ptr.is_null() {
                    read_obj_attr_path(oa_ptr)
                } else {
                    (0, String::new())
                };
                if !raw.is_empty() && !raw.to_ascii_lowercase().ends_with(".dll") {
                    eprintln!(
                        "[gbexec-sec] NtOpenSection(root={root_h:#x}, '{raw}', acc={:#x}) -> {st:#x}",
                        args[1]
                    );
                    if st == STATUS_SUCCESS && raw.contains(WINRT_ERROR) {
                        trace_winrt_error(unsafe { *(args[0] as *const u64) });
                    }
                }
            }
            if st == STATUS_OBJECT_NAME_NOT_FOUND {
                return None;
            }
            Some(st)
        }
        "NtMapViewOfSection" | "NtMapViewOfSectionEx" => {
            if !kernel_sync::is_kernel_handle(args[0]) {
                return None;
            }
            // An image is mapped by the loader in gbexec, whoever made the section.
            let extended = name == "NtMapViewOfSectionEx";
            if self_handle(args[1]) {
                let protect = args[if extended { 6 } else { 9 }] as u32;
                match ImageLayout::of_section(args[0], protect) {
                    Err(status) => return Some(status),
                    Ok(Some(image)) if extended => {
                        return Some(super::map_view(&super::plain_view(args), Some(image)));
                    }
                    Ok(Some(image)) => return Some(super::map_view(args, Some(image))),
                    Ok(None) => {}
                }
            }
            if !self_handle(args[1]) || args[2] == 0 {
                return call_kernel(name, args);
            }
            let capture = |ptr| super::creation::read::<8>(ptr).map(usize::from_le_bytes);
            let requested = match capture(args[2]) {
                Ok(base) => base,
                Err(st) => return Some(st),
            };
            let st = call_kernel(name, args)?;
            if st < 0
                && crate::runtime::TRACE_SYSCALLS.load(core::sync::atomic::Ordering::Relaxed) != 0
            {
                eprintln!(
                    "[gbexec-sec] {name}(h={:#x}, proc={:#x}, req_base={requested:#x}, alloc={:#x}, prot={:#x}) -> {st:#x}",
                    args[0], args[1], args[8], args[9]
                );
            }
            if st == STATUS_SUCCESS && requested != 0 {
                let size = args[if extended { 4 } else { 6 }];
                match (capture(args[2]), capture(size)) {
                    (Ok(mapped), Ok(len))
                        if mapped == requested && mapped.checked_add(len).is_some() =>
                    {
                        crate::runtime::untrack_vm_range(mapped, len);
                    }
                    (Err(status), _) | (_, Err(status)) => return Some(status),
                    _ => {}
                }
            }
            Some(st)
        }
        "NtUnmapViewOfSection" | "NtUnmapViewOfSectionEx" => {
            // It is complete once the program has unmapped it.
            let error = OWN_ERROR.swap(0, Ordering::Relaxed);
            if error != 0 {
                trace_winrt_error(error);
            }
            let base = args[1] as usize;
            // If gbexec tracks this view (SEC_IMAGE or legacy section), let gbexec unmap it.
            if self_handle(args[0])
                && with_nt(|st| {
                    st.mapped_views
                        .iter()
                        .any(|(&s, &n)| base >= s && base - s < n)
                })
            {
                return None;
            }
            // The kernel tracks the complete placeholder, including remote views.
            let st = call_kernel(name, args)?;
            Some(st)
        }
        "NtQuerySection" | "NtExtendSection" => {
            if !kernel_sync::is_kernel_handle(args[0]) {
                return None;
            }
            call_kernel(name, args)
        }
        "NtAreMappedFilesTheSame" => {
            let st = call_kernel(name, args)?;
            if st == STATUS_SUCCESS {
                return Some(st);
            }
            None
        }
        _ => None,
    }
}

const WINRT_ERROR: &str = "RestrictedErrorObject-";
/// With a trace: the section of an error that this program is about to report
static OWN_ERROR: AtomicU64 = AtomicU64::new(0);

/// WinRT passes an error from program to program in a section: its numbers and the readable texts.
fn trace_winrt_error(section: u64) {
    const PAGE_READONLY: u64 = 2;
    const VIEW_UNMAP: u64 = 2;
    const HEAD: usize = 64;
    const SHORTEST_TEXT: usize = 4;
    let (mut base, mut size) = (0u64, 0u64);
    let map = [
        section,
        u64::MAX,
        &raw mut base as u64,
        0,
        0,
        0,
        &raw mut size as u64,
        VIEW_UNMAP,
        0,
        PAGE_READONLY,
        0,
    ];
    if call_kernel("NtMapViewOfSection", &map) != Some(STATUS_SUCCESS) {
        return;
    }
    let bytes = unsafe { std::slice::from_raw_parts(base as *const u8, size as usize) };
    let numbers: Vec<String> = bytes[..HEAD.min(bytes.len())]
        .as_chunks::<4>()
        .0
        .iter()
        .map(|w| format!("{:08x}", u32::from_le_bytes(*w)))
        .collect();
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|u| u16::from_le_bytes(*u))
        .collect();
    let texts: Vec<String> = units
        .split(|u| !(0x20..0x7F).contains(u))
        .filter(|text| text.len() >= SHORTEST_TEXT)
        .map(String::from_utf16_lossy)
        .collect();
    eprintln!("[gbexec-winrt] error [{}] {texts:?}", numbers.join(" "));
    let _ = call_kernel(
        "NtUnmapViewOfSection",
        &[u64::MAX, base, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    );
}

fn self_handle(handle: u64) -> bool {
    matches!(handle, u64::MAX | 0xffff_ffff)
}
