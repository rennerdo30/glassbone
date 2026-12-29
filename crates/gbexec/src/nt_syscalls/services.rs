//! Who answers a system call of Windows.
//!
//! The kernel does: `glassbone.ko` has the objects, handles, files, keys and waits of all programs (docs/KERNEL.md). The
//! loader only takes part where something has to happen inside of the program itself: its memory, the views of images, its
//! threads and the start of other programs. [`own_part`] lists these calls, and there is no other answer for any call.

use super::*;
use crate::runtime::{
    handle_nt_alloc_vm, handle_nt_alloc_vm_ex, handle_nt_free_vm, handle_nt_protect_vm,
    handle_nt_write_watch, kernel_service, kernel_service_call,
};
use std::sync::OnceLock;

/// More than any service has. What a call does not use is whatever lies on the stack.
pub type Args = [u64; glassbone_uapi::GB_SERVICE_MAX_ARGS];

type OwnPart = fn(&Args) -> i32;

#[derive(Clone, Copy)]
enum Answer {
    Module(u32),
    Loader(OwnPart),
    Nobody,
}

/// By the number of the call in this ntdll.dll
static ANSWERS: [OnceLock<Answer>; NUMBERS] = [const { OnceLock::new() }; NUMBERS];
const NUMBERS: usize = 1024;

/// The calls that the loader has a part in
fn own_part(name: &str) -> Option<OwnPart> {
    Some(match name {
        // Memory of the program
        "NtAllocateVirtualMemory" => |a| unsafe { handle_nt_alloc_vm(eleven(a)) },
        "NtAllocateVirtualMemoryEx" => allocate_with_parameters,
        "NtFreeVirtualMemory" => |a| unsafe { handle_nt_free_vm(eleven(a)) },
        "NtProtectVirtualMemory" => |a| unsafe { handle_nt_protect_vm(eleven(a)) },
        "NtGetWriteWatch" => |a| unsafe { handle_nt_write_watch("NtGetWriteWatch", eleven(a)) },
        "NtResetWriteWatch" => |a| unsafe { handle_nt_write_watch("NtResetWriteWatch", eleven(a)) },
        "NtMapViewOfSection" => |a| views::map(a, false),
        "NtMapViewOfSectionEx" => |a| views::map(a, true),
        "NtUnmapViewOfSection" => |a| views::unmap(a, false),
        "NtUnmapViewOfSectionEx" => |a| views::unmap(a, true),
        "NtLockVirtualMemory" => |a| keep_in_memory(a, true),
        "NtUnlockVirtualMemory" => |a| keep_in_memory(a, false),
        "NtInitializeNlsFiles" => initialize_nls,
        "NtGetNlsSectionPtr" => nls_section,
        "NtFlushProcessWriteBuffers" => flush_write_buffers,
        // Its threads
        "NtCreateThreadEx" => threads::create,
        "NtTerminateThread" => |a| kernel_ps::terminate("NtTerminateThread", a[0], a[1] as u32),
        "NtCreateWorkerFactory" => create_worker_factory,
        "NtSetInformationProcess" => set_process_information,
        // The system call handler has done it, but for a missing CONTEXT.
        "NtGetContextThread" | "NtSetContextThread" => |_| STATUS_ACCESS_VIOLATION,
        // DbgPrintEx asks before it says anything.
        "NtQueryDebugFilterState" if dbgprint_enabled() => |_| 1,
        // Its end, and other programs
        "NtTerminateProcess" => |a| kernel_ps::terminate("NtTerminateProcess", a[0], a[1] as u32),
        "NtRaiseException" => errors::raise_exception,
        "NtRaiseHardError" => errors::raise_hard_error,
        "NtCreateUserProcess" => |a| creation::nt_create_user_process(eleven(a)),
        "NtDeviceIoControlFile" => device_control,
        _ => return None,
    })
}

fn find(name: &str) -> Answer {
    if let Some(function) = own_part(name) {
        return Answer::Loader(function);
    }
    kernel_service(name).map_or(Answer::Nobody, Answer::Module)
}

/// Does the system call that a program made. `number` is the one it used, `name` what ntdll.dll calls it.
pub fn answer(number: u32, name: &'static str, args: &Args) -> i32 {
    creation::reap_children();
    let found = ANSWERS
        .get(number as usize)
        .map_or_else(|| find(name), |answer| *answer.get_or_init(|| find(name)));
    let status = match found {
        Answer::Module(id) => kernel_service_call(id, args),
        Answer::Loader(function) => function(args),
        Answer::Nobody => {
            trace::unknown(name, args);
            STATUS_NOT_IMPLEMENTED
        }
    };
    trace::answered(name, args, status);
    status
}

/// A service of the kernel, for the loader itself
pub fn ask_kernel(name: &str, args: &[u64]) -> i32 {
    kernel_service(name).map_or(STATUS_NOT_IMPLEMENTED, |id| kernel_service_call(id, args))
}

pub(super) fn eleven(args: &Args) -> &[u64; 11] {
    args.first_chunk().expect("a call has more room than that")
}

/// `NtAllocateVirtualMemoryEx(Process, BaseAddress, RegionSize, AllocationType, PageProtection, Parameters, Count)`
fn allocate_with_parameters(args: &Args) -> i32 {
    const MEM_EXTENDED_PARAMETER: usize = 16;
    const TYPE_MASK: u64 = 0xFF;
    const ADDRESS_REQUIREMENTS: u64 = 1;
    const MOST_PARAMETERS: u64 = 16;
    const GRANULARITY: usize = 0x1_0000;
    const BELOW_2GB: u64 = 0x7FFF_FFFF; // as ZeroBits
    let mut plain = [0u64; 11];
    plain[0] = args[0];
    plain[1] = args[1];
    plain[3] = args[2];
    plain[4] = args[3];
    plain[5] = args[4];
    let (mut alignment, mut lowest, mut highest) = (GRANULARITY, 0usize, 0usize);
    let count = args[6] & 0xFFFF_FFFF;
    if args[5] != 0 && count <= MOST_PARAMETERS {
        for i in 0..count {
            let at = args[5] + i * MEM_EXTENDED_PARAMETER as u64;
            let Ok(parameter) = creation::read::<MEM_EXTENDED_PARAMETER>(at) else {
                return STATUS_ACCESS_VIOLATION;
            };
            let [kind, value] =
                [0, 8].map(|o| u64::from_le_bytes(parameter[o..o + 8].try_into().unwrap()));
            if kind & TYPE_MASK != ADDRESS_REQUIREMENTS || value == 0 {
                continue;
            }
            // MEM_ADDRESS_REQUIREMENTS: LowestStartingAddress, HighestEndingAddress, Alignment
            let Ok(wanted) = creation::read::<24>(value) else {
                return STATUS_ACCESS_VIOLATION;
            };
            let [low, high, align] =
                [0, 8, 16].map(|o| usize::from_le_bytes(wanted[o..o + 8].try_into().unwrap()));
            if low != 0 {
                lowest = low;
            }
            if high != 0 {
                highest = high;
                if high <= u32::MAX as usize && low == 0 {
                    plain[2] = BELOW_2GB;
                }
            }
            if align.is_power_of_two() && align > alignment {
                alignment = align;
            }
        }
    }
    unsafe { handle_nt_alloc_vm_ex(&plain, alignment, lowest, highest) }
}

/// `NtLockVirtualMemory` and `NtUnlockVirtualMemory`: the kernel checks the request and rounds it to pages. That they stay
/// in memory, a program can only ask for itself.
fn keep_in_memory(args: &Args, keep: bool) -> i32 {
    const SYS_MLOCK: i64 = 149;
    const SYS_MUNLOCK: i64 = 150;
    const STATUS_WORKING_SET_QUOTA: i32 = 0xC000_00A1u32 as i32;
    let (service, number) = if keep {
        ("NtLockVirtualMemory", SYS_MLOCK)
    } else {
        ("NtUnlockVirtualMemory", SYS_MUNLOCK)
    };
    let status = ask_kernel(service, args);
    if status != STATUS_SUCCESS {
        return status;
    }
    let (Ok(base), Ok(size)) = (creation::read::<8>(args[1]), creation::read::<8>(args[2])) else {
        return STATUS_ACCESS_VIOLATION;
    };
    if unsafe { syscall(number, u64::from_le_bytes(base), u64::from_le_bytes(size)) } == 0 {
        STATUS_SUCCESS
    } else {
        STATUS_WORKING_SET_QUOTA
    }
}

/// Every processor that runs a thread of this program has finished its writes when this returns.
fn flush_write_buffers(_: &Args) -> i32 {
    const SYS_MEMBARRIER: i64 = 324;
    const PRIVATE_EXPEDITED: i64 = 1 << 3;
    const REGISTER_PRIVATE_EXPEDITED: i64 = 1 << 4;
    static REGISTERED: OnceLock<bool> = OnceLock::new();
    let call = |command: i64| unsafe { syscall(SYS_MEMBARRIER, command, 0i64, 0i64) == 0 };
    if *REGISTERED.get_or_init(|| call(REGISTER_PRIVATE_EXPEDITED)) && call(PRIVATE_EXPEDITED) {
        STATUS_SUCCESS
    } else {
        STATUS_UNSUCCESSFUL
    }
}

/// The kernel says when a factory needs a thread, and a thread of the loader starts it.
fn create_worker_factory(args: &Args) -> i32 {
    if !kernel_iocp::ensure_starter() {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    ask_kernel("NtCreateWorkerFactory", args)
}

fn set_process_information(args: &Args) -> i32 {
    const THREAD_STACK_ALLOCATION: u32 = 41;
    if args[1] as u32 == THREAD_STACK_ALLOCATION {
        return allocate_stack(args[2], args[3] as usize);
    }
    ask_kernel("NtSetInformationProcess", args)
}

/// `RtlCreateUserStack` wants room for a stack. It commits the top and sets the guard pages itself.
fn allocate_stack(information: u64, length: usize) -> i32 {
    /// `PROCESS_STACK_ALLOCATION_INFORMATION`: ReserveSize, ZeroBits, StackBase
    const PLAIN: usize = 24;
    /// The extended one has a header before it.
    const EXTENDED: usize = 40;
    const HEADER: u64 = 16;
    const STACK_BASE: u64 = 16;
    let at = match length {
        PLAIN => information,
        EXTENDED.. => information + HEADER,
        _ => return STATUS_INFO_LENGTH_MISMATCH,
    };
    let Ok(size) = creation::read::<8>(at) else {
        return STATUS_ACCESS_VIOLATION;
    };
    let Some(base) = crate::stacks::reserve(usize::from_le_bytes(size)) else {
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    creation::write(at + STACK_BASE, &(base as u64).to_le_bytes())
        .err()
        .unwrap_or(STATUS_SUCCESS)
}

fn device_control(args: &Args) -> i32 {
    let status = ask_kernel("NtDeviceIoControlFile", args);
    // The kernel has seen that this is the server's file of a console.
    if args[5] as u32 == console::LAUNCH_SERVER && status == STATUS_SUCCESS {
        return console::launch_console_server(args[0], args[6]);
    }
    status
}

/// `NtInitializeNlsFiles(PVOID *BaseAddress, PLCID DefaultLocale, PLARGE_INTEGER CasingTableSize)`
fn initialize_nls(args: &Args) -> i32 {
    let Some((at, _)) = crate::runtime::map_system_data(glassbone_uapi::GB_SYSTEM_DATA_LOCALE, 0)
    else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    let mut locale = 0u32;
    ask_kernel("NtQueryDefaultLocale", &[0, &raw mut locale as u64]);
    if args[0] != 0
        && let Err(status) = creation::write(args[0], &at.to_le_bytes())
    {
        return status;
    }
    if args[1] != 0
        && let Err(status) = creation::write(args[1], &locale.to_le_bytes())
    {
        return status;
    }
    STATUS_SUCCESS
}

/// `NtGetNlsSectionPtr(SectionType, SectionData, ContextData, SectionPointer, SectionSize)`
fn nls_section(args: &Args) -> i32 {
    const CASE_MAP: u32 = 10;
    const CODE_PAGE: u32 = 11;
    const NORMALIZE: u32 = 12;
    let mut number = args[1] as u32;
    let kind = match args[0] as u32 {
        CASE_MAP => {
            number = 0; // there is one for all
            glassbone_uapi::GB_SYSTEM_DATA_CASE
        }
        CODE_PAGE => glassbone_uapi::GB_SYSTEM_DATA_CODE_PAGE,
        NORMALIZE => glassbone_uapi::GB_SYSTEM_DATA_NORMAL_FORM,
        _ => return STATUS_INVALID_PARAMETER,
    };
    let Some((at, size)) = crate::runtime::map_system_data(kind, number) else {
        return STATUS_OBJECT_NAME_NOT_FOUND;
    };
    if args[3] != 0
        && let Err(status) = creation::write(args[3], &at.to_le_bytes())
    {
        return status;
    }
    if args[4] != 0
        && let Err(status) = creation::write(args[4], &(size as u32).to_le_bytes())
    {
        return status;
    }
    STATUS_SUCCESS
}
