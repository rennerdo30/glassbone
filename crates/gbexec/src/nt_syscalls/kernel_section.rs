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

/// Dispatches Stage K7a Section system calls to `glassbone.ko`.
pub fn try_dispatch(name: &str, args: &[u64; 11]) -> Option<i32> {
    if name == "NtQueryVirtualMemory" {
        return Some(query_memory(args));
    }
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
            if st == STATUS_SUCCESS && req_base != 0 && self_handle(args[1]) {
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

fn self_handle(handle: u64) -> bool {
    matches!(handle, u64::MAX | 0xffff_ffff)
}

/// The kernel resolves the target, VMA, object grants, image identity and
/// protection. Only a self reservation allocated by this launcher needs
/// its original reserve/commit boundaries, which a host VMA does not carry.
fn query_memory(args: &[u64; 11]) -> i32 {
    let Some(id) = kernel_service("NtQueryVirtualMemory") else {
        return STATUS_NOT_IMPLEMENTED;
    };
    let class = args[2] as u32;
    if !self_handle(args[0]) || !matches!(class, 0 | 3 | 7) {
        return kernel_service_call(id, args);
    }
    let page = (args[1] as usize) & !0xfff;
    let Some(reservation) = crate::runtime::reservation_info(page) else {
        return kernel_service_call(id, args);
    };
    let mut buffer = [0u8; 48];
    let mut count = 0usize;
    let mut call = *args;
    call[3] = buffer.as_mut_ptr() as u64;
    call[4] = args[4].min(buffer.len() as u64);
    call[5] = &mut count as *mut usize as u64;
    let status = kernel_service_call(id, &call);
    if count != 0
        && args[5] != 0
        && let Err(st) = super::creation::write(args[5], &count.to_le_bytes())
    {
        return st;
    }
    if status != STATUS_SUCCESS {
        return status;
    }
    if count > buffer.len() || count as u64 > args[4] {
        return super::STATUS_INFO_LENGTH_MISMATCH;
    }
    reconcile_private(&mut buffer, class, page, &reservation);
    super::creation::write(args[3], &buffer[..count]).map_or_else(|st| st, |_| STATUS_SUCCESS)
}

fn reconcile_private(
    info: &mut [u8; 48],
    class: u32,
    page: usize,
    r: &crate::runtime::ReservationInfo,
) {
    const MEM_PRIVATE: u32 = 0x20000;
    const MEM_COMMIT: u32 = 0x1000;
    const MEM_RESERVE: u32 = 0x2000;
    if class == 0 {
        if info[40..44] != MEM_PRIVATE.to_le_bytes() || info[32..36] != MEM_COMMIT.to_le_bytes() {
            return;
        }
        let mut length = usize::from_le_bytes(info[24..32].try_into().unwrap())
            .min(r.run_end.saturating_sub(page));
        info[8..16].copy_from_slice(&r.base.to_le_bytes());
        info[16..20].copy_from_slice(&r.allocation_protect.to_le_bytes());
        if !r.committed {
            info[32..36].copy_from_slice(&MEM_RESERVE.to_le_bytes());
            info[36..40].fill(0);
        } else if crate::runtime::is_guard_page(page) {
            let mut guards = 4096;
            while guards < length && crate::runtime::is_guard_page(page + guards) {
                guards += 4096;
            }
            length = length.min(guards);
            info[36..40].copy_from_slice(&(r.allocation_protect | 0x100).to_le_bytes());
        }
        info[24..32].copy_from_slice(&length.to_le_bytes());
    } else {
        let private = if class == 3 { MEM_PRIVATE } else { 1 };
        if info[12..16] != private.to_le_bytes() {
            return;
        }
        info[..8].copy_from_slice(&r.base.to_le_bytes());
        info[8..12].copy_from_slice(&r.allocation_protect.to_le_bytes());
        info[16..24].copy_from_slice(&r.len.to_le_bytes());
        info[24..32].copy_from_slice(&r.commit_charge.to_le_bytes());
    }
}
