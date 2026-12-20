//! Dispatcher objects (Event, Mutant, Semaphore, Timer) and waits served by
//! `glassbone.ko` (docs/KERNEL.md, stage K2).
//!
//! Unnamed dispatcher objects — and any object created under a kernel directory
//! handle — live in the kernel's object manager (`GB_HANDLE_KIND_KERNEL`) and
//! sleep on the kernel dispatcher's wait lists instead of userspace condvars or
//! polling loops. Named objects under gbexec's temporary namespace stay in
//! gbexec until the namespace directories switch to the kernel.

use super::{
    ObjectAttributes, STATUS_INVALID_PARAMETER, STATUS_NOT_IMPLEMENTED, STATUS_SUCCESS,
    STATUS_TIMEOUT, STATUS_WAIT_0, deliver_pending_user_apcs, read_unicode_string,
};
use crate::runtime::{kernel_handle_kind, kernel_service, kernel_service_call};
use glassbone_uapi::GB_HANDLE_KIND_KERNEL;
use std::ptr;
use std::time::{Duration, Instant};

const STATUS_ABANDONED_WAIT_0: i32 = 0x0000_0080;
const STATUS_USER_APC: i32 = 0x0000_00C0;
const STATUS_KERNEL_APC: i32 = 0x0000_0100;

/// Whether the running kernel exposes the K2 dispatcher system services.
pub fn is_available() -> bool {
    kernel_service("NtCreateEvent").is_some()
}

/// Whether `h` is a real handle in the kernel's object manager table.
pub fn is_kernel_handle(h: u64) -> bool {
    h != 0 && h != u64::MAX && h != u64::MAX - 1 && kernel_handle_kind(h) == GB_HANDLE_KIND_KERNEL
}

fn is_kernel_namespace_path(oa_ptr: u64) -> bool {
    if oa_ptr == 0 {
        return false;
    }
    let oa = unsafe { &*(oa_ptr as *const ObjectAttributes) };
    if oa.root_directory != 0 {
        return is_kernel_handle(oa.root_directory);
    }
    read_unicode_string(oa.object_name).is_some_and(|n| {
        let low = n.to_ascii_lowercase();
        low.starts_with("\\kernelobjects\\")
            || low.starts_with("\\sessions\\")
            || low.starts_with("\\basenamedobjects\\")
            || low.starts_with("\\security\\")
    })
}

fn is_kernel_create_target(oa_ptr: u64) -> bool {
    if oa_ptr == 0 {
        return true;
    }
    let oa = unsafe { &*(oa_ptr as *const ObjectAttributes) };
    if oa.root_directory != 0 {
        return is_kernel_handle(oa.root_directory);
    }
    read_unicode_string(oa.object_name).is_none_or(|n| n.is_empty())
        || is_kernel_namespace_path(oa_ptr)
}

fn is_kernel_open_target(oa_ptr: u64) -> bool {
    is_kernel_namespace_path(oa_ptr)
}

/// Whether `glassbone.ko` serves this dispatcher system call.
pub fn routes(name: &str, args: &[u64; 11]) -> bool {
    if !is_available() {
        return false;
    }
    match name {
        "NtCreateEvent" | "NtCreateMutant" | "NtCreateSemaphore" | "NtCreateTimer" => {
            is_kernel_create_target(args[2])
        }
        "NtCreateTimer2" | "NtCreateIRTimer" => true,
        "NtOpenEvent" | "NtOpenMutant" | "NtOpenSemaphore" | "NtOpenTimer" => {
            is_kernel_open_target(args[2])
        }
        "NtSetEvent" | "NtResetEvent" | "NtClearEvent" | "NtPulseEvent" | "NtQueryEvent"
        | "NtReleaseMutant" | "NtQueryMutant" | "NtReleaseSemaphore" | "NtQuerySemaphore"
        | "NtSetTimer" | "NtSetTimerEx" | "NtSetTimer2" | "NtSetIRTimer" | "NtCancelTimer"
        | "NtCancelTimer2" | "NtQueryTimer" => is_kernel_handle(args[0]),
        "NtSignalAndWaitForSingleObject" => is_kernel_handle(args[0]) && is_kernel_handle(args[1]),
        "NtSetInformationObject" => is_kernel_handle(args[0]),
        "NtQueryObject" => {
            let class = args[1] as u32;
            matches!(class, 0..=2 | 4) && is_kernel_handle(args[0])
        }
        "NtDelayExecution" => true,
        _ => false,
    }
}

fn call_raw(name: &str, args: &[u64; 11]) -> i32 {
    let Some(id) = kernel_service(name) else {
        return STATUS_NOT_IMPLEMENTED;
    };
    kernel_service_call(id, args)
}

fn compute_relative_deadline(timeout_ptr: u64) -> Option<Instant> {
    if timeout_ptr == 0 {
        return None;
    }
    let raw = unsafe { *(timeout_ptr as *const i64) };
    if raw >= 0 {
        return None;
    }
    let abs_100ns = raw.unsigned_abs();
    let ns = abs_100ns.saturating_mul(100);
    Some(Instant::now() + Duration::from_nanos(ns))
}

fn next_timeout_arg(
    orig_ptr: u64,
    rel_deadline: Option<Instant>,
    scratch: &mut i64,
) -> Option<u64> {
    let Some(dl) = rel_deadline else {
        return Some(orig_ptr);
    };
    let rem = dl.saturating_duration_since(Instant::now());
    if rem.is_zero() {
        return None;
    }
    let rem_100ns = (rem.as_nanos() / 100).max(1).min(i64::MAX as u128) as i64;
    *scratch = -rem_100ns;
    Some((scratch as *mut i64) as u64)
}

/// Runs `NtWaitForSingleObject` in `glassbone.ko`, restarting transparently on
/// non-fatal Linux signals (`STATUS_KERNEL_APC`) and delivering pending user APCs.
pub fn wait_single(args: &[u64; 11]) -> i32 {
    let alertable = (args[1] & 0xFF) != 0;
    if alertable && deliver_pending_user_apcs() {
        return STATUS_USER_APC;
    }
    let orig_to = args[2];
    let rel_deadline = compute_relative_deadline(orig_to);
    let mut scratch: i64 = 0;
    let mut cur_args = *args;

    loop {
        let st = call_raw("NtWaitForSingleObject", &cur_args);
        if st != STATUS_KERNEL_APC {
            return st;
        }
        if alertable && deliver_pending_user_apcs() {
            return STATUS_USER_APC;
        }
        let Some(next_to) = next_timeout_arg(orig_to, rel_deadline, &mut scratch) else {
            return STATUS_TIMEOUT;
        };
        cur_args[2] = next_to;
    }
}

/// Runs `NtWaitForMultipleObjects` in `glassbone.ko` when all handles belong to the kernel.
pub fn wait_multiple(args: &[u64; 11]) -> i32 {
    let alertable = (args[3] & 0xFF) != 0;
    if alertable && deliver_pending_user_apcs() {
        return STATUS_USER_APC;
    }
    let orig_to = args[4];
    let rel_deadline = compute_relative_deadline(orig_to);
    let mut scratch: i64 = 0;
    let mut cur_args = *args;

    loop {
        let st = call_raw("NtWaitForMultipleObjects", &cur_args);
        if st != STATUS_KERNEL_APC {
            return st;
        }
        if alertable && deliver_pending_user_apcs() {
            return STATUS_USER_APC;
        }
        let Some(next_to) = next_timeout_arg(orig_to, rel_deadline, &mut scratch) else {
            return STATUS_TIMEOUT;
        };
        cur_args[4] = next_to;
    }
}

/// Runs `NtSignalAndWaitForSingleObject` in `glassbone.ko`. If the wait half is
/// interrupted by a Linux signal (`STATUS_KERNEL_APC`), only the wait is retried
/// so `SignalHandle` is never signaled twice.
pub fn signal_and_wait(args: &[u64; 11]) -> i32 {
    let alertable = (args[2] & 0xFF) != 0;
    let orig_to = args[3];
    let rel_deadline = compute_relative_deadline(orig_to);

    let st = call_raw("NtSignalAndWaitForSingleObject", args);
    if st != STATUS_KERNEL_APC {
        return st;
    }
    if alertable && deliver_pending_user_apcs() {
        return STATUS_USER_APC;
    }
    let mut scratch: i64 = 0;
    let mut wait_args = [0u64; 11];
    wait_args[0] = args[1];
    wait_args[1] = args[2];
    loop {
        let Some(next_to) = next_timeout_arg(orig_to, rel_deadline, &mut scratch) else {
            return STATUS_TIMEOUT;
        };
        wait_args[2] = next_to;
        let wst = call_raw("NtWaitForSingleObject", &wait_args);
        if wst != STATUS_KERNEL_APC {
            return wst;
        }
        if alertable && deliver_pending_user_apcs() {
            return STATUS_USER_APC;
        }
    }
}

/// Runs `NtDelayExecution` in `glassbone.ko`.
pub fn delay_execution(args: &[u64; 11]) -> i32 {
    let alertable = (args[0] & 0xFF) != 0;
    if alertable && deliver_pending_user_apcs() {
        return STATUS_USER_APC;
    }
    let orig_to = args[1];
    let rel_deadline = compute_relative_deadline(orig_to);
    let mut scratch: i64 = 0;
    let mut cur_args = *args;

    loop {
        let st = call_raw("NtDelayExecution", &cur_args);
        if st != STATUS_KERNEL_APC {
            if alertable && deliver_pending_user_apcs() {
                return STATUS_USER_APC;
            }
            return st;
        }
        if alertable && deliver_pending_user_apcs() {
            return STATUS_USER_APC;
        }
        let Some(next_to) = next_timeout_arg(orig_to, rel_deadline, &mut scratch) else {
            return STATUS_SUCCESS;
        };
        cur_args[1] = next_to;
    }
}

/// Dispatches any K2 system call for which `routes(name, args)` returned `true`.
pub fn call(name: &str, args: &[u64; 11]) -> i32 {
    match name {
        "NtDelayExecution" => delay_execution(args),
        "NtSignalAndWaitForSingleObject" => signal_and_wait(args),
        "NtSetTimerEx" => {
            let info_class = args[1] as u32;
            let info_ptr = args[2] as *const u8;
            let info_len = args[3] as u32;
            if info_class != 0 || info_ptr.is_null() || info_len < 0x28 {
                return STATUS_INVALID_PARAMETER;
            }
            let due_val = unsafe { ptr::read_unaligned(info_ptr as *const i64) };
            let apc_routine = unsafe { ptr::read_unaligned(info_ptr.add(0x08) as *const u64) };
            let apc_ctx = unsafe { ptr::read_unaligned(info_ptr.add(0x10) as *const u64) };
            let resume = unsafe { ptr::read_unaligned(info_ptr.add(0x18)) };
            let period_ms = unsafe { ptr::read_unaligned(info_ptr.add(0x20) as *const u32) };
            let prev_ptr = if info_len >= 0x30 {
                unsafe { ptr::read_unaligned(info_ptr.add(0x28) as *const u64) }
            } else {
                0
            };
            let mut set_args = [0u64; 11];
            set_args[0] = args[0];
            set_args[1] = (&due_val as *const i64) as u64;
            set_args[2] = apc_routine;
            set_args[3] = apc_ctx;
            set_args[4] = u64::from(resume);
            set_args[5] = u64::from(period_ms);
            set_args[6] = prev_ptr;
            call_raw("NtSetTimer", &set_args)
        }
        "NtCreateEvent" | "NtOpenEvent" => {
            let st = call_raw(name, args);
            if crate::runtime::TRACE_SYSCALLS.load(std::sync::atomic::Ordering::Relaxed) != 0 {
                let oa_ptr = args[2];
                let (root, ev_name) = if oa_ptr != 0 {
                    let oa = unsafe { &*(oa_ptr as *const ObjectAttributes) };
                    (
                        oa.root_directory,
                        read_unicode_string(oa.object_name).unwrap_or_default(),
                    )
                } else {
                    (0, String::new())
                };
                let out_h = if st >= 0 && args[0] != 0 {
                    unsafe { *(args[0] as *const u64) }
                } else {
                    0
                };
                eprintln!(
                    "[gbexec-ev] {name}(root={root:#x}, '{ev_name}', a3={:#x}, a4={:#x}) -> h={out_h:#x} st={:#x}",
                    args[3], args[4], st as u32
                );
            }
            st
        }
        _ => call_raw(name, args),
    }
}

/// Non-blocking poll (and consume if signaled) of a single kernel waitable handle.
pub fn try_wait_single(h: u64) -> bool {
    let zero: i64 = 0;
    let mut args = [0u64; 11];
    args[0] = h;
    args[1] = 0;
    args[2] = (&zero as *const i64) as u64;
    let st = call_raw("NtWaitForSingleObject", &args);
    st == STATUS_WAIT_0 || st == STATUS_ABANDONED_WAIT_0
}

/// Non-consuming readiness probe for mixed `WaitAll` across kernel + legacy gbexec handles.
pub fn is_signaled_non_consuming(h: u64) -> bool {
    let mut buf = [0u8; 16];
    let mut retlen: u32 = 0;
    let mut args = [0u64; 11];
    args[0] = h;
    args[1] = 0;
    args[2] = buf.as_mut_ptr() as u64;
    args[4] = (&mut retlen as *mut u32) as u64;

    args[3] = 8;
    if call_raw("NtQueryEvent", &args) == STATUS_SUCCESS {
        let state = i32::from_ne_bytes(buf[4..8].try_into().unwrap());
        return state > 0;
    }
    if call_raw("NtQuerySemaphore", &args) == STATUS_SUCCESS {
        let count = i32::from_ne_bytes(buf[0..4].try_into().unwrap());
        return count > 0;
    }
    if call_raw("NtQueryMutant", &args) == STATUS_SUCCESS {
        let count = i32::from_ne_bytes(buf[0..4].try_into().unwrap());
        let owned = buf[4] != 0;
        return count > 0 || owned;
    }
    args[3] = 16;
    if call_raw("NtQueryTimer", &args) == STATUS_SUCCESS {
        return buf[8] != 0;
    }
    args[1] = 20; // ThreadIsTerminated
    args[3] = 4;
    if call_raw("NtQueryInformationThread", &args) == STATUS_SUCCESS {
        return u32::from_ne_bytes(buf[0..4].try_into().unwrap()) != 0;
    }
    false
}

/// Signals a kernel Event handle (for internal gbexec callers such as async I/O completion).
pub fn set_event(h: u64) -> bool {
    let mut args = [0u64; 11];
    args[0] = h;
    call_raw("NtSetEvent", &args) == STATUS_SUCCESS
}

/// Resets a kernel Event handle.
pub fn reset_event(h: u64) -> bool {
    let mut args = [0u64; 11];
    args[0] = h;
    call_raw("NtClearEvent", &args) == STATUS_SUCCESS
}
