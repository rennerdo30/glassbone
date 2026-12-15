//! Native completion ports, wait packets and worker factories live in the
//! Object Manager. The kernel sees every packet source, including deferred
//! device completions. Its launch request is only a host-thread handoff.
//! Windows itself supplies the thread entry point and processes the work.

use super::{
    STATUS_INSUFFICIENT_RESOURCES, STATUS_NOT_IMPLEMENTED, deliver_pending_user_apcs, kernel_sync,
    run_worker_factory_deferred_work,
};
use crate::runtime::{GB_FD, TRACE_SYSCALLS, ioctl, kernel_service, kernel_service_call};
use glassbone_uapi::{
    GB_WORKER_DROP, GB_WORKER_JOIN, GB_WORKER_WAIT, GLASSBONE_IOC_WORKER_START, GbWorkerStart,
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

pub(crate) fn attach_worker(ticket: u64) -> bool {
    worker_start(GB_WORKER_JOIN, ticket).is_ok()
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
        let tid = crate::runtime::spawn_factory_thread(
            req.start_routine,
            req.start_parameter,
            req.ticket,
        );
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

fn ensure_starter() -> bool {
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

/// Whether the running kernel exposes the K6b IoCompletion & WorkerFactory services.
pub fn is_available() -> bool {
    kernel_service("NtCreateIoCompletion").is_some()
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

/// Dispatches Stage K6b IoCompletion, WaitCompletionPacket, and WorkerFactory
/// system calls to `glassbone.ko`.
pub fn try_dispatch(name: &str, args: &[u64; 11]) -> Option<i32> {
    if !is_available() {
        return None;
    }
    match name {
        "NtCreateIoCompletion" => call_kernel(name, args),
        "NtSetIoCompletion" | "NtSetIoCompletionEx" => {
            if !kernel_sync::is_kernel_handle(args[0]) {
                return None;
            }
            call_kernel(name, args)
        }
        "NtQueryIoCompletion" => {
            if !kernel_sync::is_kernel_handle(args[0]) {
                return None;
            }
            call_kernel(name, args)
        }
        "NtRemoveIoCompletion" | "NtRemoveIoCompletionEx" => {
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
        "NtCreateWaitCompletionPacket" => call_kernel(name, args),
        "NtAssociateWaitCompletionPacket" => {
            // Only route directly to glassbone.ko when the wait packet, IoCompletion,
            // AND target object are all real kernel handles; mixed associations with
            // legacy gbexec named events fall back to gbexec's event_wait_packets
            // (which still post into the real kernel IoCompletion port via IocpQueue::Kernel).
            if !kernel_sync::is_kernel_handle(args[0])
                || !kernel_sync::is_kernel_handle(args[1])
                || !kernel_sync::is_kernel_handle(args[2])
            {
                return None;
            }
            call_kernel(name, args)
        }
        "NtCancelWaitCompletionPacket" => {
            if !kernel_sync::is_kernel_handle(args[0]) {
                return None;
            }
            // If this kernel wait packet was associated with a legacy gbexec object,
            // let gbexec's handler cancel it there; otherwise cancel in glassbone.ko.
            if super::has_legacy_wait_packet_assoc(args[0]) {
                return None;
            }
            call_kernel(name, args)
        }
        "NtCreateWorkerFactory" => {
            let iocp_h = args[3];
            if !kernel_sync::is_kernel_handle(iocp_h) {
                return None;
            }
            if !ensure_starter() {
                return Some(STATUS_INSUFFICIENT_RESOURCES);
            }
            call_kernel(name, args)
        }
        "NtReleaseWorkerFactoryWorker"
        | "NtSetInformationWorkerFactory"
        | "NtQueryInformationWorkerFactory"
        | "NtWorkerFactoryWorkerReady"
        | "NtShutdownWorkerFactory" => {
            if !kernel_sync::is_kernel_handle(args[0]) {
                return None;
            }
            call_kernel(name, args)
        }
        "NtWaitForWorkViaWorkerFactory" => {
            if !kernel_sync::is_kernel_handle(args[0]) {
                return None;
            }
            run_worker_factory_deferred_work(args[4]);
            loop {
                let st = call_kernel(name, args)?;
                if st == STATUS_KERNEL_APC {
                    let _ = deliver_pending_user_apcs();
                    continue;
                }
                return Some(st);
            }
        }
        _ => None,
    }
}
