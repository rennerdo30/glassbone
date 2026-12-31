//! The end of threads and programs. The kernel decides what happens and says it with the answer; a thread or a program can
//! only leave Linux by itself, so that is done here.

use super::{STATUS_NOT_IMPLEMENTED, STATUS_SUCCESS, STATUS_UNSUCCESSFUL};
use crate::runtime::{self, kernel_service};
use glassbone_uapi::{
    GB_TERMINATE_ACTION_INDEX, GB_TERMINATE_DRAIN_PEERS, GB_TERMINATE_EXIT_GROUP,
    GB_TERMINATE_EXIT_THREAD, GB_TERMINATE_RETURN, GB_TERMINATE_STATUS_INDEX,
};
use std::sync::atomic::Ordering;

const CURRENT_PROCESS: u64 = u64::MAX;
const CURRENT_THREAD: u64 = u64::MAX - 1;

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
    crate::stacks::leave();
    unsafe {
        runtime::prctl(59, 0, 0, 0, 0);
        runtime::syscall(60, code as i64); // SYS_exit leaves peers running
    }
    std::process::abort()
}

/// Whether an open handle is one of this program
pub fn is_this_program(handle: u64) -> bool {
    const UNIQUE_PROCESS_ID: usize = 32; // PROCESS_BASIC_INFORMATION
    let mut info = [0u8; 48];
    super::ask_kernel(
        "NtQueryInformationProcess",
        &[handle, 0, info.as_mut_ptr() as u64, info.len() as u64, 0],
    ) == STATUS_SUCCESS
        && info[UNIQUE_PROCESS_ID..UNIQUE_PROCESS_ID + 4]
            == runtime::current_win_pid().to_le_bytes()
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

pub fn terminate(name: &str, handle: u64, code: u32) -> i32 {
    let Some(id) = kernel_service(name) else {
        return STATUS_NOT_IMPLEMENTED;
    };
    if name == "NtTerminateProcess" && handle != 0 && handle != CURRENT_PROCESS {
        log_ending_another(handle, code);
    }
    if name == "NtTerminateProcess" && handle == 0 {
        crate::stacks::keep_all();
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
