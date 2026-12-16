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
    STATUS_INVALID_HANDLE, STATUS_NOT_IMPLEMENTED, deliver_pending_user_apcs, kernel_sync,
};
use crate::runtime::{kernel_service, kernel_service_call};

const STATUS_KERNEL_APC: i32 = 0x0000_0100;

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
                return Some(st);
            }
        }
        "NtRequestWaitReplyPort" | "NtReplyWaitReceivePort" | "NtReplyWaitReceivePortEx" => {
            if !kernel_sync::is_kernel_handle(args[0]) {
                return Some(STATUS_INVALID_HANDLE);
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
                return Some(STATUS_INVALID_HANDLE);
            }
            call_kernel(name, args)
        }
        "NtAlpcSendWaitReceivePort" => {
            if !kernel_sync::is_kernel_handle(args[0]) {
                return Some(STATUS_INVALID_HANDLE);
            }
            Some(send_wait_receive(args))
        }
        "NtAlpcSetInformation"
        | "NtAlpcQueryInformation"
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
                return Some(STATUS_INVALID_HANDLE);
            }
            call_kernel(name, args)
        }
        "NtAlpcCreatePortSection" => {
            if !kernel_sync::is_kernel_handle(args[0]) {
                return Some(STATUS_INVALID_HANDLE);
            }
            call_kernel(name, args)
        }
        "NtAlpcOpenSenderProcess" | "NtAlpcOpenSenderThread" => {
            if !kernel_sync::is_kernel_handle(args[1]) {
                return Some(STATUS_INVALID_HANDLE);
            }
            call_kernel(name, args)
        }
        "NtSetDefaultHardErrorPort" => {
            if !kernel_sync::is_kernel_handle(args[0]) {
                return Some(STATUS_INVALID_HANDLE);
            }
            call_kernel(name, args)
        }
        _ => None,
    }
}
