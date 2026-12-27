//! Native completion ports, wait packets and worker factories live in the
//! Object Manager. The kernel sees every packet source, including deferred
//! device completions. Its launch request is only a host-thread handoff.
//! Windows itself supplies the thread entry point and processes the work.

use super::{
    STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_HANDLE, STATUS_NOT_IMPLEMENTED, kernel_sync,
};
use crate::runtime::{GB_FD, TRACE_SYSCALLS, ioctl, kernel_service, kernel_service_call};
use glassbone_uapi::{
    GB_WORKER_ARM, GB_WORKER_DROP, GB_WORKER_HELD, GB_WORKER_HOLD, GB_WORKER_JOIN, GB_WORKER_WAIT,
    GLASSBONE_IOC_WORKER_START, GbWorkerStart,
};
use std::io::{Error, ErrorKind, Write};
use std::sync::Mutex;
use std::sync::atomic::Ordering;
use std::thread::JoinHandle;

const STATUS_KERNEL_APC: i32 = 0x0000_0100;

static STARTER: Mutex<Option<JoinHandle<()>>> = Mutex::new(None);

fn worker_start(op: u32, ticket: u64) -> std::io::Result<GbWorkerStart> {
    loop {
        let mut req = GbWorkerStart {
            op,
            ticket,
            ..GbWorkerStart::default()
        };
        let fd = GB_FD.load(Ordering::Acquire);
        if unsafe { ioctl(fd, GLASSBONE_IOC_WORKER_START, &mut req) } == 0 {
            return Ok(req);
        }
        let e = Error::last_os_error();
        if e.kind() != ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// Reports a new thread to the kernel. `Some(true)`: another process created it, and it has to use
/// [`wait_for_creator`] before it runs Windows code.
pub(crate) fn attach_worker(ticket: u64) -> Option<bool> {
    worker_start(GB_WORKER_JOIN, ticket)
        .ok()
        .map(|req| req.flags & GB_WORKER_HELD != 0)
}

/// The creator of this thread wants it held: from here on the kernel counts, and [`wait_for_creator`] waits.
pub(crate) fn hold_start() -> bool {
    worker_start(GB_WORKER_ARM, 0).is_ok()
}

/// Returns true once the thread may run.
pub(crate) fn wait_for_creator() -> bool {
    worker_start(GB_WORKER_HOLD, 0).is_ok()
}

fn serve_starts() {
    loop {
        let req = match worker_start(GB_WORKER_WAIT, 0) {
            Ok(req) => req,
            Err(e) => {
                let _ = writeln!(
                    std::io::stderr(),
                    "[gbexec-iocp] worker dispatch stopped ({e})"
                );
                break;
            }
        };
        let tid = crate::runtime::spawn_thread(crate::runtime::ThreadStart {
            routine: req.start_routine,
            argument: req.start_parameter,
            suspended: false,
            ticket: Some(req.ticket),
            stack: crate::stacks::Size {
                commit: req.stack_commit as usize,
                reserve: req.stack_reserve as usize,
            },
        });
        if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
            let _ = writeln!(
                std::io::stderr(),
                "[gbexec-iocp] factory start tid={tid:?} flags={}",
                req.flags
            );
        }
        if tid.is_none() {
            // Return an unconsumed start, including a failed TEB allocation.
            // A closed factory or a thread already admitted owns no ticket.
            if worker_start(GB_WORKER_DROP, req.ticket).is_ok() {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }
    }
}

/// The thread that starts others for the kernel: for worker factories and for other processes.
pub(crate) fn ensure_starter() -> bool {
    let Ok(mut guard) = STARTER.lock() else {
        return false;
    };
    if guard.as_ref().is_some_and(|thread| !thread.is_finished()) {
        return true;
    }
    *guard = std::thread::Builder::new()
        .name("gb-wf-start".to_string())
        .stack_size(256 * 1024)
        .spawn(serve_starts)
        .ok();
    guard.is_some()
}

fn call_kernel(name: &str, args: &[u64; 11]) -> Option<i32> {
    let id = kernel_service(name)?;
    Some(kernel_service_call(id, args))
}

pub fn post_packet(iocp_h: u64, key_ctx: u64, apc_ctx: u64, status: i32, info: usize) -> i32 {
    let mut args = [0u64; 11];
    args[0] = iocp_h;
    args[1] = key_ctx;
    args[2] = apc_ctx;
    args[3] = (status as u32) as u64;
    args[4] = info as u64;
    call_kernel("NtSetIoCompletion", &args).unwrap_or(STATUS_NOT_IMPLEMENTED)
}

/// Queue membership, grants and deferred sends belong to the kernel. A
/// signal that interrupts a wait resumes the wait without replaying a send.
pub fn try_dispatch(name: &str, args: &[u64; 11]) -> Option<i32> {
    match name {
        "NtCreateIoCompletion"
        | "NtSetIoCompletion"
        | "NtSetIoCompletionEx"
        | "NtQueryIoCompletion"
        | "NtCreateWaitCompletionPacket"
        | "NtAssociateWaitCompletionPacket"
        | "NtCancelWaitCompletionPacket"
        | "NtReleaseWorkerFactoryWorker"
        | "NtSetInformationWorkerFactory"
        | "NtQueryInformationWorkerFactory"
        | "NtWorkerFactoryWorkerReady"
        | "NtShutdownWorkerFactory" => {}
        "NtCreateWorkerFactory" => {
            if !kernel_sync::is_kernel_handle(args[3]) {
                return Some(STATUS_INVALID_HANDLE);
            }
            if !ensure_starter() {
                return Some(STATUS_INSUFFICIENT_RESOURCES);
            }
        }
        "NtRemoveIoCompletion" | "NtRemoveIoCompletionEx" | "NtWaitForWorkViaWorkerFactory" => {
            let mut wait = *args;
            loop {
                let status = call_kernel(name, &wait).unwrap_or(STATUS_NOT_IMPLEMENTED);
                if status != STATUS_KERNEL_APC {
                    return Some(status);
                }
                if name == "NtWaitForWorkViaWorkerFactory" {
                    wait[4] = 0;
                }
            }
        }
        _ => return None,
    }
    Some(call_kernel(name, args).unwrap_or(STATUS_NOT_IMPLEMENTED))
}
