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

fn trace_alpc_enabled() -> bool {
    super::TRACE_SYSCALLS.load(std::sync::atomic::Ordering::Relaxed) != 0
}

/// Dispatches Stage K6c ALPC system calls to `glassbone.ko`.
pub fn try_dispatch(name: &str, args: &[u64; 11]) -> Option<i32> {
    if !is_available() {
        return None;
    }
    match name {
        "NtAlpcCreatePort" | "NtCreatePort" | "NtCreateWaitablePort" => {
            let st = call_kernel(name, args)?;
            if trace_alpc_enabled() {
                let (_, pname) =
                    super::read_obj_attr_path(args[1] as *const super::ObjectAttributes);
                let out_h = if st >= 0 && args[0] != 0 {
                    unsafe { *(args[0] as *const u64) }
                } else {
                    0
                };
                eprintln!(
                    "[gbexec-alpc] {name}('{pname}') -> h={out_h:#x} st={:#x}",
                    st as u32
                );
            }
            Some(st)
        }
        "NtAlpcConnectPort" | "NtAlpcConnectPortEx" | "NtConnectPort" | "NtSecureConnectPort" => {
            loop {
                let st = call_kernel(name, args)?;
                if st == STATUS_KERNEL_APC {
                    let _ = deliver_pending_user_apcs();
                    continue;
                }
                if trace_alpc_enabled() {
                    let pname = if name == "NtAlpcConnectPortEx" {
                        super::read_obj_attr_path(args[1] as *const super::ObjectAttributes).1
                    } else {
                        super::read_unicode_string(args[1] as *const super::UnicodeString)
                            .unwrap_or_default()
                    };
                    let out_h = if st >= 0 && args[0] != 0 {
                        unsafe { *(args[0] as *const u64) }
                    } else {
                        0
                    };
                    eprintln!(
                        "[gbexec-alpc] {name}('{pname}') -> h={out_h:#x} st={:#x}",
                        st as u32
                    );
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
            let st = call_kernel(name, args)?;
            if trace_alpc_enabled() {
                let out_h = if st >= 0 && args[0] != 0 {
                    unsafe { *(args[0] as *const u64) }
                } else {
                    0
                };
                eprintln!(
                    "[gbexec-alpc] Accept(listen={:#x}, accept={}) -> h={out_h:#x} st={:#x}",
                    args[1], args[6], st as u32
                );
            }
            Some(st)
        }
        "NtAlpcSendWaitReceivePort" => {
            if !kernel_sync::is_kernel_handle(args[0]) {
                return Some(STATUS_INVALID_HANDLE);
            }
            let st = send_wait_receive(args);
            if trace_alpc_enabled() {
                let stype = if args[2] != 0 {
                    unsafe { *((args[2] + 4) as *const u16) }
                } else {
                    0
                };
                let smid = if args[2] != 0 {
                    unsafe { *((args[2] + 24) as *const u32) }
                } else {
                    0
                };
                let rtype = if st >= 0 && args[4] != 0 {
                    unsafe { *((args[4] + 4) as *const u16) }
                } else {
                    0
                };
                let rmid = if st >= 0 && args[4] != 0 {
                    unsafe { *((args[4] + 24) as *const u32) }
                } else {
                    0
                };
                let rdlen = if st >= 0 && args[4] != 0 {
                    unsafe { *(args[4] as *const u16) }
                } else {
                    0
                };
                if st >= 0 && args[4] != 0 && rdlen >= 4 {
                    let nw = ((rdlen as usize) / 4).min(12);
                    let mut words = String::new();
                    for wi in 0..nw {
                        let w = unsafe { *((args[4] + 40 + (wi * 4) as u64) as *const u32) };
                        if wi > 0 {
                            words.push(' ');
                        }
                        let _ = std::fmt::Write::write_fmt(&mut words, format_args!("{w:08x}"));
                    }
                    eprintln!(
                        "[gbexec-alpc] SWR(h={:#x}, flg={:#x}, s={}(t={:#x},id={}), r={}(t={:#x},id={},dl={rdlen} [{words}])) -> {:#x}",
                        args[0],
                        args[1],
                        args[2] != 0,
                        stype,
                        smid,
                        args[4] != 0,
                        rtype,
                        rmid,
                        st as u32
                    );
                } else {
                    eprintln!(
                        "[gbexec-alpc] SWR(h={:#x}, flg={:#x}, s={}(t={:#x},id={}), r={}(t={:#x},id={})) -> {:#x}",
                        args[0],
                        args[1],
                        args[2] != 0,
                        stype,
                        smid,
                        args[4] != 0,
                        rtype,
                        rmid,
                        st as u32
                    );
                }
            }
            Some(st)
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
