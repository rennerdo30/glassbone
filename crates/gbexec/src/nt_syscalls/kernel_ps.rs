//! Process and Thread objects and system services served by `glassbone.ko`
//! (docs/KERNEL.md, stage K3).
//!
//! `NtOpenProcess`, `NtOpenThread`, `NtGetNextProcess`, and `NtGetNextThread`
//! return real kernel `Process` / `Thread` handles (`GB_HANDLE_KIND_KERNEL`)
//! backed by `_EPROCESS` / `_ETHREAD` in the kernel's Object Manager.
//! `NtReadVirtualMemory`, `NtWriteVirtualMemory`, `NtTerminateProcess`,
//! `NtQueryInformationProcess`, `NtQueryInformationThread`, and
//! `NtSetInformationThread` forward directly to `glassbone.ko` for pseudo
//! handles (`-1`/`-2`) and real kernel handles, falling back to `gbexec` only
//! for legacy `NtCreateUserProcess` / `NtCreateThreadEx` handles or unported
//! information classes (`STATUS_NOT_IMPLEMENTED`).

use super::{PEB_ADDRESS, STATUS_NOT_IMPLEMENTED, STATUS_SUCCESS, kernel_sync, with_nt};
use crate::runtime::{kernel_service, kernel_service_call};
use std::ptr;
use std::sync::atomic::Ordering;

const CURRENT_PROCESS: u64 = u64::MAX;
const CURRENT_PROCESS_32: u64 = 0xFFFF_FFFF;
const CURRENT_THREAD: u64 = u64::MAX - 1;
const CURRENT_THREAD_32: u64 = 0xFFFF_FFFE;

/// Whether the running kernel exposes the K3 process/thread system services.
pub fn is_available() -> bool {
    kernel_service("NtOpenProcess").is_some()
}

fn is_current_process(h: u64) -> bool {
    h == CURRENT_PROCESS || h == CURRENT_PROCESS_32
}

fn is_current_thread(h: u64) -> bool {
    h == CURRENT_THREAD || h == CURRENT_THREAD_32
}

fn call_kernel(name: &str, args: &[u64; 11]) -> Option<i32> {
    let id = kernel_service(name)?;
    Some(kernel_service_call(id, args))
}

/// Resolves a real kernel `Process` handle (`GB_HANDLE_KIND_KERNEL`) to its
/// numeric PID via `NtQueryInformationProcess(ProcessBasicInformation)`.
pub fn kernel_process_pid(h: u64) -> Option<u32> {
    if !kernel_sync::is_kernel_handle(h) {
        return None;
    }
    let id = kernel_service("NtQueryInformationProcess")?;
    let mut pbi = [0u8; 48];
    let mut args = [0u64; 11];
    args[0] = h;
    args[1] = 0; // ProcessBasicInformation
    args[2] = pbi.as_mut_ptr() as u64;
    args[3] = pbi.len() as u64;
    if kernel_service_call(id, &args) == STATUS_SUCCESS {
        let pid = u64::from_le_bytes(pbi[32..40].try_into().ok()?) as u32;
        if pid != 0 {
            return Some(pid);
        }
    }
    None
}

/// Resolves a real kernel `Thread` handle (`GB_HANDLE_KIND_KERNEL`) to its
/// numeric TID via `NtQueryInformationThread(ThreadBasicInformation)`.
pub fn kernel_thread_tid(h: u64) -> Option<u32> {
    if !kernel_sync::is_kernel_handle(h) {
        return None;
    }
    let id = kernel_service("NtQueryInformationThread")?;
    let mut tbi = [0u8; 48];
    let mut args = [0u64; 11];
    args[0] = h;
    args[1] = 0; // ThreadBasicInformation
    args[2] = tbi.as_mut_ptr() as u64;
    args[3] = tbi.len() as u64;
    if kernel_service_call(id, &args) == STATUS_SUCCESS {
        let tid = u64::from_le_bytes(tbi[24..32].try_into().ok()?) as u32;
        if tid != 0 {
            return Some(tid);
        }
    }
    None
}

/// Dispatches Stage K3 Process & Thread system calls to `glassbone.ko`.
/// Returns `None` to fall back to `gbexec` for legacy handles or unported
/// information classes.
pub fn try_dispatch(name: &str, args: &[u64; 11]) -> Option<i32> {
    if !is_available() {
        return None;
    }
    match name {
        "NtOpenProcess" | "NtOpenThread" | "NtGetNextProcess" => call_kernel(name, args),
        "NtGetNextThread" => {
            let proc_ok = is_current_process(args[0]) || kernel_sync::is_kernel_handle(args[0]);
            let prev_ok = args[1] == 0 || kernel_sync::is_kernel_handle(args[1]);
            if !proc_ok || !prev_ok {
                return None;
            }
            let mut adj = *args;
            if is_current_process(adj[0]) {
                adj[0] = CURRENT_PROCESS;
            }
            call_kernel(name, &adj)
        }
        "NtTerminateProcess" => {
            if is_current_process(args[0]) {
                // Record the 32-bit NT exit status in kernel _EPROCESS, then let
                // gbexec perform its normal exit sequence.
                let mut adj = *args;
                adj[0] = CURRENT_PROCESS;
                let _ = call_kernel(name, &adj);
                return None;
            }
            if kernel_sync::is_kernel_handle(args[0]) {
                return call_kernel(name, args);
            }
            None
        }
        "NtReadVirtualMemory" | "NtWriteVirtualMemory" => {
            if is_current_process(args[0]) {
                let mut adj = *args;
                adj[0] = CURRENT_PROCESS;
                return call_kernel(name, &adj);
            }
            if kernel_sync::is_kernel_handle(args[0]) {
                return call_kernel(name, args);
            }
            None
        }
        "NtQueryInformationProcess" => {
            let is_self = is_current_process(args[0]);
            if !is_self && !kernel_sync::is_kernel_handle(args[0]) {
                return None;
            }
            let mut adj = *args;
            if is_self {
                adj[0] = CURRENT_PROCESS;
            }
            let st = call_kernel(name, &adj)?;
            if st == STATUS_NOT_IMPLEMENTED {
                return None;
            }
            // If ProcessBasicInformation on self ran before GB_REGISTER_PROCESS,
            // make sure PebBaseAddress is still populated from PEB_ADDRESS.
            if st == STATUS_SUCCESS && is_self && (args[1] as u32) == 0 && (args[3] as u32) == 48 {
                let out = args[2] as *mut u8;
                if !out.is_null() {
                    let cur_peb = unsafe { ptr::read_unaligned(out.add(8) as *const u64) };
                    if cur_peb == 0 {
                        let peb = PEB_ADDRESS.load(Ordering::Acquire);
                        if peb != 0 {
                            unsafe {
                                ptr::copy_nonoverlapping(peb.to_le_bytes().as_ptr(), out.add(8), 8);
                            }
                        }
                    }
                }
            }
            Some(st)
        }
        "NtQueryInformationThread" => {
            let is_self = is_current_thread(args[0]);
            if !is_self && !kernel_sync::is_kernel_handle(args[0]) {
                return None;
            }
            let mut adj = *args;
            if is_self {
                adj[0] = CURRENT_THREAD;
            }
            let st = call_kernel(name, &adj)?;
            if st == STATUS_NOT_IMPLEMENTED {
                return None;
            }
            let class = args[1] as u32;
            let len = args[3] as u32;
            let out = args[2] as *mut u8;
            if st == STATUS_SUCCESS && !out.is_null() {
                if class == 0 && len == 48 {
                    // Populate TebBaseAddress from gbexec's per-thread TEB table when KTHREAD.Teb == 0.
                    let teb_cur = unsafe { ptr::read_unaligned(out.add(8) as *const u64) };
                    if teb_cur == 0 {
                        let tid = unsafe { ptr::read_unaligned(out.add(24) as *const u64) } as u32;
                        let teb64 = with_nt(|s| {
                            s.thread_tebs
                                .iter()
                                .find(|(t, _)| *t == tid)
                                .map(|(_, teb)| *teb)
                                .unwrap_or(0)
                        });
                        if teb64 != 0 {
                            unsafe {
                                ptr::copy_nonoverlapping(
                                    teb64.to_le_bytes().as_ptr(),
                                    out.add(8),
                                    8,
                                );
                            }
                        }
                    }
                } else if class == 9 && len == 8 {
                    // If Win32StartAddress was never explicitly set, let gbexec fill the entry point.
                    let start = unsafe { ptr::read_unaligned(out as *const u64) };
                    if start == 0 {
                        return None;
                    }
                }
            }
            Some(st)
        }
        "NtSetInformationThread" => {
            let is_self = is_current_thread(args[0]);
            if !is_self && !kernel_sync::is_kernel_handle(args[0]) {
                return None;
            }
            let mut adj = *args;
            if is_self {
                adj[0] = CURRENT_THREAD;
            }
            let st = call_kernel(name, &adj)?;
            if st == STATUS_NOT_IMPLEMENTED {
                return None;
            }
            Some(st)
        }
        _ => None,
    }
}
