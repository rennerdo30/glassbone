//! Kernel Section objects and mapped views served by `glassbone.ko`
//! (docs/KERNEL.md, stage K7a).
//!
//! Anonymous and named pagefile-backed sections live as real `Section` Object
//! Manager objects in `glassbone.ko` (`GB_HANDLE_KIND_KERNEL`), backed by
//! kernel shmem (`shmem_file_setup`) with zero `/dev/shm/gb_ntsec_*` files and
//! automatic unlink when the last handle closes. `SEC_IMAGE` PE image mapping
//! and temporary WoW64 sections (`KnownDlls32`)
//! continue to fall back to `gbexec` until real `smss`/`csrss` boot.

use super::{
    NtObject, ObjectAttributes, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS, UnicodeString,
    kernel_sync, read_obj_attr_path, with_nt,
};
use crate::runtime::{kernel_service, kernel_service_call};
use std::ptr;

const SEC_IMAGE: u32 = 0x0100_0000;
const STATUS_NOT_MAPPED_VIEW: i32 = 0xC000_0019u32 as i32;
const STATUS_NOT_IMPLEMENTED: i32 = 0xC000_0002u32 as i32;
const MEM_PRESERVE_PLACEHOLDER: u32 = 0x0000_0002;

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

/// Dispatches Stage K7a Section system calls to `glassbone.ko`.
pub fn try_dispatch(name: &str, args: &[u64; 11]) -> Option<i32> {
    if !is_available() {
        return None;
    }
    match name {
        "NtCreateSection" | "NtCreateSectionEx" => {
            let alloc_attrs = args[5] as u32;
            let file_h = args[6];
            if crate::runtime::TRACE_SYSCALLS.load(core::sync::atomic::Ordering::Relaxed) != 0 {
                eprintln!(
                    "[gbexec-sec] {name} protection={:#x} attributes={alloc_attrs:#x} file={file_h:#x}",
                    args[4]
                );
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
                if root_lower.contains("knowndlls32")
                    || lower.starts_with("\\knowndlls32\\")
                    || lower.contains("dbwin_buffer")
                {
                    return None;
                }
            }
            let st = call_with_resolved_oa(name, args, 2)?;
            if st == STATUS_OBJECT_NAME_NOT_FOUND {
                return None;
            }
            Some(st)
        }
        "NtMapViewOfSection" | "NtMapViewOfSectionEx" => {
            if !kernel_sync::is_kernel_handle(args[0]) {
                return None;
            }
            let base_ptr = args[2] as *const u64;
            let req_base = if !base_ptr.is_null() {
                unsafe { *base_ptr }
            } else {
                0
            };
            let st = call_kernel(name, args)?;
            if st == STATUS_SUCCESS && req_base != 0 {
                let vsz_ptr = if name == "NtMapViewOfSectionEx" {
                    args[4] as *const usize
                } else {
                    args[6] as *const usize
                };
                if !base_ptr.is_null() && !vsz_ptr.is_null() {
                    let mapped = unsafe { *base_ptr } as usize;
                    let sz = unsafe { *vsz_ptr };
                    crate::runtime::untrack_vm_range(mapped, sz);
                }
            }
            Some(st)
        }
        "NtUnmapViewOfSection" | "NtUnmapViewOfSectionEx" => {
            let base = args[1] as usize;
            // If gbexec tracks this view (SEC_IMAGE or legacy section), let gbexec unmap it.
            let is_local = with_nt(|st| st.mapped_views.contains_key(&base));
            if is_local {
                return None;
            }
            let st = call_kernel(name, args)?;
            if st == STATUS_NOT_MAPPED_VIEW {
                return None;
            }
            if st == STATUS_SUCCESS
                && name == "NtUnmapViewOfSectionEx"
                && ((args[2] as u32) & MEM_PRESERVE_PLACEHOLDER) != 0
            {
                crate::runtime::track_vm_reservation(base, 4096);
            }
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
        "NtQueryVirtualMemory" => {
            let class = args[2] as u32;
            if class != 0 && class != 2 && class != 3 {
                return None;
            }
            let st = call_kernel(name, args)?;
            if st == STATUS_NOT_MAPPED_VIEW {
                return None;
            }
            Some(st)
        }
        _ => None,
    }
}
