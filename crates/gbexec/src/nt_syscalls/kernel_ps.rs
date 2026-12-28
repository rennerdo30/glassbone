//! Process and Thread objects and system services served by `glassbone.ko`
//! (docs/KERNEL.md, stage K3).
//!
//! `NtOpenProcess`, `NtOpenThread`, `NtGetNextProcess`, and `NtGetNextThread`
//! return real kernel `Process` / `Thread` handles (`GB_HANDLE_KIND_KERNEL`)
//! backed by `_EPROCESS` / `_ETHREAD` in the kernel's Object Manager.
//! Process status, address space access and lifetime decisions all belong to
//! these objects, including after a child has exited. Only the calling task
//! can perform the final host thread or group exit requested by the kernel.

use super::{STATUS_NOT_IMPLEMENTED, STATUS_SUCCESS, STATUS_UNSUCCESSFUL, kernel_sync, with_nt};
use crate::runtime::{self, kernel_service, kernel_service_call};
use glassbone_uapi::{
    GB_TERMINATE_ACTION_INDEX, GB_TERMINATE_DRAIN_PEERS, GB_TERMINATE_EXIT_GROUP,
    GB_TERMINATE_EXIT_THREAD, GB_TERMINATE_RETURN, GB_TERMINATE_STATUS_INDEX,
};
use std::ptr;
use std::sync::atomic::Ordering;

const CURRENT_PROCESS: u64 = u64::MAX;
const CURRENT_PROCESS_32: u64 = 0xFFFF_FFFF;
const CURRENT_THREAD: u64 = u64::MAX - 1;
const CURRENT_THREAD_32: u64 = 0xFFFF_FFFE;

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

#[derive(Debug, PartialEq, Eq)]
enum Disposition {
    Return,
    Thread(u32),
    Group(u32),
    Rundown(u32),
}

fn disposition(status: i32, action: u64, code: u64) -> Result<Disposition, i32> {
    if status != STATUS_SUCCESS {
        return Err(status);
    }
    let code = u32::try_from(code).map_err(|_| STATUS_UNSUCCESSFUL)?;
    match action {
        GB_TERMINATE_RETURN => Ok(Disposition::Return),
        GB_TERMINATE_EXIT_THREAD => Ok(Disposition::Thread(code)),
        GB_TERMINATE_EXIT_GROUP => Ok(Disposition::Group(code)),
        GB_TERMINATE_DRAIN_PEERS => Ok(Disposition::Rundown(code)),
        _ => Err(STATUS_UNSUCCESSFUL),
    }
}

/// Somebody else has ended this thread. It does the rest itself, as if it had asked for it.
pub(crate) fn end_this_thread(code: u32) -> ! {
    let _ = terminate("NtTerminateThread", CURRENT_THREAD, code);
    finish_thread(code)
}

/// Nobody handles an exception. The exit status is its code.
pub(crate) fn end_this_process(code: u32) -> ! {
    let _ = terminate("NtTerminateProcess", CURRENT_PROCESS, code);
    unsafe { runtime::_exit(code as i32) }
}

fn finish_thread(code: u32) -> ! {
    let tid = runtime::current_win_tid();
    let done = with_nt(|st| st.thread_sync.get(&tid).map(std::sync::Arc::clone));
    if let Some(done) = done
        && let Ok(mut status) = done.0.lock()
    {
        *status = Some(code);
        done.1.notify_all();
    }
    super::unregister_thread_teb(tid);
    crate::stacks::leave();
    unsafe {
        runtime::prctl(59, 0, 0, 0, 0);
        runtime::syscall(60, code as i64); // SYS_exit leaves peers running
    }
    std::process::abort()
}

/// Logs that this process is about to end another one.
fn log_ending_another(handle: u64, code: u32) {
    const UNIQUE_PROCESS_ID: usize = 32; // PROCESS_BASIC_INFORMATION
    let mut info = [0u8; 48];
    let args = [
        handle,
        0, // ProcessBasicInformation
        info.as_mut_ptr() as u64,
        info.len() as u64,
        0,
    ];
    let known = kernel_service("NtQueryInformationProcess")
        .is_some_and(|id| runtime::kernel_service_reply(id, &args).nt_status == STATUS_SUCCESS);
    let cid = u32::from_le_bytes(
        info[UNIQUE_PROCESS_ID..UNIQUE_PROCESS_ID + 4]
            .try_into()
            .unwrap(),
    );
    let target = match runtime::linux_pid_from_win(cid) {
        Some(pid) if known => format!("{} ({pid})", runtime::program_name(pid)),
        _ => "a process".to_string(),
    };
    runtime::log_process_event(&format!("ends {target} with 0x{code:08x}"));
}

fn terminate(name: &str, handle: u64, code: u32) -> i32 {
    let Some(id) = kernel_service(name) else {
        return STATUS_NOT_IMPLEMENTED;
    };
    if name == "NtTerminateProcess" && handle != 0 && handle != CURRENT_PROCESS {
        log_ending_another(handle, code);
    }
    let mut request = [handle, u64::from(code)];
    // The call with NULL first ends the other threads. A second one is needed only if one of them
    // cannot end, for example in a driver.
    for attempt in 0..2 {
        let reply = runtime::kernel_service_reply(id, &request);
        match disposition(
            reply.nt_status,
            reply.args[GB_TERMINATE_ACTION_INDEX],
            reply.args[GB_TERMINATE_STATUS_INDEX],
        ) {
            Err(status) => return status,
            Ok(Disposition::Return) => return STATUS_SUCCESS,
            Ok(Disposition::Group(status)) => {
                if status != 0 {
                    runtime::log_process_event(&format!("ended with 0x{status:08x}"));
                }
                if super::TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
                    eprintln!(
                        "[gbexec-nt] NtTerminateProcess(pid={}, h={handle:#x}, code=0x{status:08x} ({status}))",
                        std::process::id()
                    );
                }
                unsafe { runtime::_exit(status as i32) }
            }
            Ok(Disposition::Thread(status)) => finish_thread(status),
            Ok(Disposition::Rundown(status))
                if attempt == 0 && name == "NtTerminateProcess" && handle == 0 =>
            {
                match runtime::kernel_wait_rundown() {
                    STATUS_SUCCESS => return STATUS_SUCCESS,
                    0x102 => request[1] = u64::from(status),
                    error => return error,
                }
            }
            _ => return STATUS_UNSUCCESSFUL,
        }
    }
    STATUS_UNSUCCESSFUL
}

/// No PID-based fallback. Missing services and invalid handles fail at the NT boundary.
pub fn try_dispatch(name: &str, args: &[u64; 11]) -> Option<i32> {
    match name {
        "NtTerminateProcess" | "NtTerminateThread" => {
            let handle = match name {
                "NtTerminateProcess" if is_current_process(args[0]) => CURRENT_PROCESS,
                "NtTerminateThread" if is_current_thread(args[0]) => CURRENT_THREAD,
                _ => args[0],
            };
            Some(terminate(name, handle, args[1] as u32))
        }
        "NtOpenProcess"
        | "NtGetNextProcess"
        | "NtCreateJobObject"
        | "NtOpenJobObject"
        | "NtTerminateJobObject"
        | "NtQueryInformationJobObject"
        | "NtSetInformationJobObject" => {
            Some(call_kernel(name, args).unwrap_or(STATUS_NOT_IMPLEMENTED))
        }
        "NtAssignProcessToJobObject" => {
            let mut adj = *args;
            if is_current_process(args[1]) {
                adj[1] = CURRENT_PROCESS;
            }
            Some(call_kernel(name, &adj).unwrap_or(STATUS_NOT_IMPLEMENTED))
        }
        "NtCompareObjects" => {
            let mut adj = *args;
            for h in &mut adj[..2] {
                if is_current_process(*h) {
                    *h = CURRENT_PROCESS;
                } else if is_current_thread(*h) {
                    *h = CURRENT_THREAD;
                }
            }
            Some(call_kernel(name, &adj).unwrap_or(STATUS_NOT_IMPLEMENTED))
        }
        "NtIsProcessInJob" => {
            let mut adj = *args;
            if is_current_process(args[0]) {
                adj[0] = CURRENT_PROCESS;
            }
            Some(call_kernel(name, &adj).unwrap_or(STATUS_NOT_IMPLEMENTED))
        }
        "NtGetNextThread"
        | "NtSuspendProcess"
        | "NtResumeProcess"
        | "NtReadVirtualMemory"
        | "NtWriteVirtualMemory"
        | "NtQueryInformationProcess" => {
            let mut adj = *args;
            if is_current_process(args[0]) {
                adj[0] = CURRENT_PROCESS;
            }
            Some(call_kernel(name, &adj).unwrap_or(STATUS_NOT_IMPLEMENTED))
        }
        "NtOpenThread" => call_kernel(name, args),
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
            call_kernel(name, &adj)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn termination_preserves_all_nt_status_bits() {
        for code in [0, 0x103, 0x1234_565a, 0xc000_0005, u32::MAX] {
            assert_eq!(
                disposition(0, GB_TERMINATE_EXIT_GROUP, u64::from(code)),
                Ok(Disposition::Group(code))
            );
            assert_eq!(
                disposition(0, GB_TERMINATE_EXIT_THREAD, u64::from(code)),
                Ok(Disposition::Thread(code))
            );
            assert_eq!(
                disposition(0, GB_TERMINATE_DRAIN_PEERS, u64::from(code)),
                Ok(Disposition::Rundown(code))
            );
        }
    }

    #[test]
    fn termination_never_uses_a_failed_or_unknown_disposition() {
        assert_eq!(disposition(-1, GB_TERMINATE_EXIT_GROUP, 5), Err(-1));
        assert_eq!(
            disposition(0, GB_TERMINATE_RETURN, 0),
            Ok(Disposition::Return)
        );
        assert!(disposition(0, u64::MAX, 5).is_err());
        assert!(disposition(0, GB_TERMINATE_EXIT_GROUP, 1 << 32).is_err());
    }
}
