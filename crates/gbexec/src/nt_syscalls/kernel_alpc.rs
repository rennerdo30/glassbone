//! Kernel ALPC (Advanced Local Procedure Call) system calls served by
//! `glassbone.ko` (docs/KERNEL.md, stage K6c).
//!
//! All ALPC connection and communication ports live as real `ALPC Port` Object
//! Manager objects in `glassbone.ko` (`GB_HANDLE_KIND_KERNEL`), passing
//! messages directly in kernel memory across processes, sharing shmem section
//! views via `shmem_file_setup` + `vm_mmap`/`vm_munmap`, posting completions
//! directly to kernel `IoCompletion` ports, and enforcing real Ring-0 sender
//! impersonation / sender process & thread open / SID queries.

use super::{
    STATUS_NOT_IMPLEMENTED, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_SUCCESS,
    deliver_pending_user_apcs, kernel_iocp, kernel_sync,
};
use crate::runtime::{kernel_service, kernel_service_call};
use std::ptr;

const STATUS_KERNEL_APC: i32 = 0x0000_0100;
const ALPC_ASSOCIATE_COMPLETION_PORT_INFO: u32 = 2;

/// Whether the running kernel exposes the K6c ALPC system services.
pub fn is_available() -> bool {
    kernel_service("NtAlpcCreatePort").is_some()
}

fn call_kernel(name: &str, args: &[u64; 11]) -> Option<i32> {
    let id = kernel_service(name)?;
    Some(kernel_service_call(id, args))
}

/// Invokes kernel `NtAlpcSendWaitReceivePort`, restarting on `STATUS_KERNEL_APC`.
pub fn send_wait_receive(args: &[u64; 11]) -> i32 {
    loop {
        let Some(st) = call_kernel("NtAlpcSendWaitReceivePort", args) else {
            return STATUS_NOT_IMPLEMENTED;
        };
        if st == STATUS_KERNEL_APC {
            let _ = deliver_pending_user_apcs();
            continue;
        }
        return st;
    }
}

/// Dispatches Stage K6c ALPC system calls to `glassbone.ko`.
pub fn try_dispatch(name: &str, args: &[u64; 11]) -> Option<i32> {
    if !is_available() {
        return None;
    }
    match name {
        "NtAlpcCreatePort" => call_kernel(name, args),
        "NtAlpcConnectPort" | "NtAlpcConnectPortEx" | "NtConnectPort" | "NtSecureConnectPort" => {
            loop {
                let st = call_kernel(name, args)?;
                if st == STATUS_KERNEL_APC {
                    let _ = deliver_pending_user_apcs();
                    continue;
                }
                // If no real server registered this port in glassbone.ko, fall back to
                // gbexec so standalone processes without lsass/services/csrss can still use
                // built-in fallback stubs when applicable.
                if st == STATUS_OBJECT_NAME_NOT_FOUND {
                    return None;
                }
                return Some(st);
            }
        }
        "NtRequestWaitReplyPort" => {
            if !kernel_sync::is_kernel_handle(args[0]) {
                return None;
            }
            loop {
                let st = call_kernel(name, args)?;
                if st == STATUS_KERNEL_APC {
                    let _ = deliver_pending_user_apcs();
                    continue;
                }
                return Some(st);
            }
        }
        "NtAlpcAcceptConnectPort" => {
            if !kernel_sync::is_kernel_handle(args[1]) {
                return None;
            }
            call_kernel(name, args)
        }
        "NtAlpcSendWaitReceivePort" => {
            if !kernel_sync::is_kernel_handle(args[0]) {
                return None;
            }
            Some(send_wait_receive(args))
        }
        "NtAlpcSetInformation" => {
            if !kernel_sync::is_kernel_handle(args[0]) {
                return None;
            }
            let st = call_kernel(name, args)?;
            if st == STATUS_SUCCESS
                && (args[1] as u32) == ALPC_ASSOCIATE_COMPLETION_PORT_INFO
                && args[2] != 0
                && (args[3] as u32) >= 16
            {
                let iocp_h =
                    unsafe { ptr::read_unaligned((args[2] as *const u8).add(8) as *const u64) };
                if iocp_h != 0 {
                    kernel_iocp::maybe_spawn_for_iocp(iocp_h);
                }
            }
            Some(st)
        }
        "NtAlpcQueryInformation"
        | "NtAlpcQueryInformationMessage"
        | "NtAlpcDisconnectPort"
        | "NtAlpcDeletePortSection"
        | "NtAlpcCreateSectionView"
        | "NtAlpcDeleteSectionView"
        | "NtAlpcCreateSecurityContext"
        | "NtAlpcDeleteSecurityContext"
        | "NtAlpcRevokeSecurityContext"
        | "NtAlpcCreateResourceReserve"
        | "NtAlpcDeleteResourceReserve"
        | "NtAlpcCancelMessage"
        | "NtAlpcImpersonateClientOfPort"
        | "NtAlpcImpersonateClientContainerOfPort" => {
            if !kernel_sync::is_kernel_handle(args[0]) {
                return None;
            }
            call_kernel(name, args)
        }
        "NtAlpcCreatePortSection" => {
            if !kernel_sync::is_kernel_handle(args[0]) {
                return None;
            }
            let st = call_kernel(name, args)?;
            if st == STATUS_NOT_IMPLEMENTED {
                return None;
            }
            Some(st)
        }
        "NtAlpcOpenSenderProcess" | "NtAlpcOpenSenderThread" => {
            if !kernel_sync::is_kernel_handle(args[1]) {
                return None;
            }
            call_kernel(name, args)
        }
        "NtSetDefaultHardErrorPort" => {
            if !kernel_sync::is_kernel_handle(args[0]) {
                return None;
            }
            call_kernel(name, args)
        }
        _ => None,
    }
}
