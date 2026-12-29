//! Threads of this program. The kernel checks the request and has the thread object; the thread itself is started here.

use super::services::{Args, ask_kernel};
use super::*;
use crate::runtime;

const CREATE_SUSPENDED: u32 = 1;
const THREAD_ALL_ACCESS: u64 = 0x1F_FFFF;
const PS_ATTRIBUTE_CLIENT_ID: u64 = 0x1_0003;
const PS_ATTRIBUTE_TEB_ADDRESS: u64 = 0x1_0004;

/// `THREAD_BASIC_INFORMATION`: its TEB, then the ids of the process and the thread
struct Identity {
    teb: [u8; 8],
    client: [u8; 16],
}

fn identity(thread: u64) -> Option<Identity> {
    const BASIC_INFORMATION: u64 = 0;
    let mut info = [0u8; 48];
    let status = ask_kernel(
        "NtQueryInformationThread",
        &[
            thread,
            BASIC_INFORMATION,
            info.as_mut_ptr() as u64,
            info.len() as u64,
            0,
        ],
    );
    (status == STATUS_SUCCESS).then(|| Identity {
        teb: info[8..16].try_into().unwrap(),
        client: info[16..32].try_into().unwrap(),
    })
}

/// Answers the `PS_ATTRIBUTE_LIST`: its length, then entries of kind, size, address and where to write the size.
fn tell_attributes(list: u64, thread: &Identity) -> Result<(), i32> {
    const ENTRY: u64 = 32;
    const LONGEST_LIST: u64 = 4096;
    let length = u64::from_le_bytes(creation::read::<8>(list)?).min(LONGEST_LIST);
    for at in (8..)
        .step_by(ENTRY as usize)
        .take_while(|at| at + ENTRY <= length)
    {
        let entry = creation::read::<{ ENTRY as usize }>(list + at)?;
        let [kind, size, address, written] =
            [0, 8, 16, 24].map(|o| u64::from_le_bytes(entry[o..o + 8].try_into().unwrap()));
        let value: &[u8] = match kind {
            PS_ATTRIBUTE_CLIENT_ID => &thread.client,
            PS_ATTRIBUTE_TEB_ADDRESS => &thread.teb,
            _ => continue,
        };
        if address == 0 || size < value.len() as u64 {
            continue;
        }
        creation::write(address, value)?;
        if written != 0 {
            creation::write(written, &(value.len() as u64).to_le_bytes())?;
        }
    }
    Ok(())
}

/// `NtCreateThreadEx(ThreadHandle, Access, ObjectAttributes, Process, Start, Argument, Flags, ZeroBits, StackSize,
/// MaximumStackSize, AttributeList)`
pub fn create(args: &Args) -> i32 {
    const THREAD_QUERY_SET_WIN32_START_ADDRESS: u64 = 9;
    // The kernel starts threads in other programs itself.
    let status = ask_kernel("NtCreateThreadEx", args);
    if status != STATUS_NOT_IMPLEMENTED {
        return status;
    }
    // It is held until there is a handle to it, so that it cannot end before.
    let Some(tid) = runtime::spawn_thread(runtime::ThreadStart {
        routine: args[4],
        argument: args[5],
        suspended: true,
        ticket: None,
        stack: crate::stacks::Size {
            commit: args[8] as usize,
            reserve: args[9] as usize,
        },
    }) else {
        return STATUS_NOT_SUPPORTED;
    };
    let client = [u64::from(runtime::current_win_pid()), u64::from(tid)];
    let mut own = 0u64;
    let open = |handle: &mut u64, access: u64, attributes: u64| {
        ask_kernel(
            "NtOpenThread",
            &[
                ptr::from_mut(handle) as u64,
                access,
                attributes,
                client.as_ptr() as u64,
            ],
        )
    };
    let mut status = open(&mut own, THREAD_ALL_ACCESS, 0);
    if status != STATUS_SUCCESS {
        return status;
    }
    ask_kernel(
        "NtSetInformationThread",
        &[
            own,
            THREAD_QUERY_SET_WIN32_START_ADDRESS,
            &raw const args[4] as u64,
            8,
        ],
    );
    let mut given = 0u64;
    if args[0] != 0 {
        let access = if args[1] != 0 {
            args[1]
        } else {
            THREAD_ALL_ACCESS
        };
        status = open(&mut given, access, args[2]);
        if status == STATUS_SUCCESS {
            status = creation::write(args[0], &given.to_le_bytes())
                .err()
                .unwrap_or(STATUS_SUCCESS);
        }
    }
    if status == STATUS_SUCCESS && args[10] != 0 {
        status = identity(own)
            .ok_or(STATUS_UNSUCCESSFUL)
            .and_then(|thread| tell_attributes(args[10], &thread))
            .err()
            .unwrap_or(STATUS_SUCCESS);
    }
    if status != STATUS_SUCCESS {
        ask_kernel("NtTerminateThread", &[own, status as u32 as u64]);
        if given != 0 {
            runtime::kernel_close_handle(given);
        }
    } else if args[6] as u32 & CREATE_SUSPENDED == 0 {
        ask_kernel("NtResumeThread", &[own, 0]);
    }
    runtime::kernel_close_handle(own);
    status
}

/// `NtGetContextThread` and `NtSetContextThread` for another thread: the kernel stops it for that. None for the calling
/// thread, whose registers are at hand.
pub fn context_of_another_thread(service: &str, args: &Args) -> Option<i32> {
    let status = ask_kernel(service, args);
    (status != STATUS_NOT_SUPPORTED).then_some(status)
}
