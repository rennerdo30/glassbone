//! Kernel I/O Completion Ports, Wait Completion Packets, and Worker Factories
//! served by `glassbone.ko` (docs/KERNEL.md, stage K6b).
//!
//! `IoCompletion`, `WaitCompletionPacket`, and `TpWorkerFactory` objects live
//! as real Object Manager types in `glassbone.ko` (`GB_HANDLE_KIND_KERNEL`).
//! `gbexec` keeps only a tiny per-process spawn table for `TpWorkerFactory` so
//! `TppWorkerThread` OS threads are spawned in user space when work arrives
//! (until `NtCreateThreadEx` moves into the kernel).

use super::{
    STATUS_NOT_IMPLEMENTED, STATUS_SUCCESS, deliver_pending_user_apcs, kernel_sync,
    run_worker_factory_deferred_work,
};
use crate::runtime::{TRACE_SYSCALLS, kernel_service, kernel_service_call};
use std::collections::HashMap;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

const STATUS_KERNEL_APC: i32 = 0x0000_0100;

struct WfSpawnMeta {
    start_routine: u64,
    start_param: u64,
    max_threads: u32,
    spawned: AtomicU32,
    shutdown: AtomicBool,
}

#[derive(Default)]
struct WfSpawnRegistry {
    by_wf: HashMap<u64, Arc<WfSpawnMeta>>,
    by_iocp: HashMap<u64, Arc<WfSpawnMeta>>,
}

static WF_SPAWN: OnceLock<Mutex<WfSpawnRegistry>> = OnceLock::new();

fn spawn_registry() -> &'static Mutex<WfSpawnRegistry> {
    WF_SPAWN.get_or_init(|| Mutex::new(WfSpawnRegistry::default()))
}

/// Whether the running kernel exposes the K6b IoCompletion & WorkerFactory services.
pub fn is_available() -> bool {
    kernel_service("NtCreateIoCompletion").is_some()
}

fn call_kernel(name: &str, args: &[u64; 11]) -> Option<i32> {
    let id = kernel_service(name)?;
    Some(kernel_service_call(id, args))
}

fn maybe_spawn_worker(meta: &Arc<WfSpawnMeta>) {
    if meta.shutdown.load(Ordering::Acquire) || meta.start_routine == 0 {
        return;
    }
    let cap = meta.max_threads.clamp(1, 4);
    let cur = meta.spawned.load(Ordering::Acquire);
    if cur < cap
        && meta
            .spawned
            .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    {
        if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
            let _ = writeln!(
                std::io::stderr(),
                "[gbexec-iocp] kernel WorkerFactory spawning TppWorkerThread #{}/{cap} (start={:#x}, param={:#x})",
                cur + 1,
                meta.start_routine,
                meta.start_param
            );
        }
        let _ = crate::runtime::spawn_win32_thread(meta.start_routine, meta.start_param, false);
    }
}

pub fn maybe_spawn_for_iocp(iocp_h: u64) {
    let meta = spawn_registry()
        .lock()
        .ok()
        .and_then(|g| g.by_iocp.get(&iocp_h).cloned());
    if let Some(m) = meta {
        maybe_spawn_worker(&m);
    }
}

fn maybe_spawn_for_wf(wf_h: u64) {
    let meta = spawn_registry()
        .lock()
        .ok()
        .and_then(|g| g.by_wf.get(&wf_h).cloned());
    if let Some(m) = meta {
        maybe_spawn_worker(&m);
    }
}

/// Posts a completion packet to a real kernel `IoCompletion` handle and wakes/spawns
/// any attached `TpWorkerFactory` thread.
pub fn post_packet(iocp_h: u64, key_ctx: u64, apc_ctx: u64, status: i32, info: usize) -> i32 {
    let mut args = [0u64; 11];
    args[0] = iocp_h;
    args[1] = key_ctx;
    args[2] = apc_ctx;
    args[3] = (status as u32) as u64;
    args[4] = info as u64;
    let st = call_kernel("NtSetIoCompletion", &args).unwrap_or(STATUS_NOT_IMPLEMENTED);
    if st == STATUS_SUCCESS {
        maybe_spawn_for_iocp(iocp_h);
    }
    st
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
            let st = call_kernel(name, args)?;
            if st == STATUS_SUCCESS {
                maybe_spawn_for_iocp(args[0]);
            }
            Some(st)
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
            let st = call_kernel(name, args)?;
            if st == STATUS_SUCCESS && args[7] != 0 {
                let already = unsafe { *(args[7] as *const u8) } != 0;
                if already {
                    maybe_spawn_for_iocp(args[1]);
                }
            }
            Some(st)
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
            let st = call_kernel(name, args)?;
            if st == STATUS_SUCCESS && args[0] != 0 {
                let wf_h = unsafe { *(args[0] as *const u64) };
                let meta = Arc::new(WfSpawnMeta {
                    start_routine: args[5],
                    start_param: args[6],
                    max_threads: (args[7] as u32).max(4),
                    spawned: AtomicU32::new(0),
                    shutdown: AtomicBool::new(false),
                });
                if let Ok(mut reg) = spawn_registry().lock() {
                    reg.by_wf.insert(wf_h, Arc::clone(&meta));
                    reg.by_iocp.insert(iocp_h, meta);
                }
            }
            Some(st)
        }
        "NtReleaseWorkerFactoryWorker" => {
            if !kernel_sync::is_kernel_handle(args[0]) {
                return None;
            }
            let st = call_kernel(name, args)?;
            if st == STATUS_SUCCESS {
                maybe_spawn_for_wf(args[0]);
            }
            Some(st)
        }
        "NtSetInformationWorkerFactory" => {
            if !kernel_sync::is_kernel_handle(args[0]) {
                return None;
            }
            let st = call_kernel(name, args)?;
            if st == STATUS_SUCCESS && (args[1] as u32) == 4 && args[2] != 0 {
                let min_t = unsafe { *(args[2] as *const u32) };
                if min_t > 0 {
                    maybe_spawn_for_wf(args[0]);
                }
            }
            Some(st)
        }
        "NtQueryInformationWorkerFactory" | "NtWorkerFactoryWorkerReady" => {
            if !kernel_sync::is_kernel_handle(args[0]) {
                return None;
            }
            call_kernel(name, args)
        }
        "NtShutdownWorkerFactory" => {
            if !kernel_sync::is_kernel_handle(args[0]) {
                return None;
            }
            if let Ok(reg) = spawn_registry().lock()
                && let Some(meta) = reg.by_wf.get(&args[0])
            {
                meta.shutdown.store(true, Ordering::Release);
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
                if st == STATUS_SUCCESS {
                    maybe_spawn_for_wf(args[0]);
                }
                return Some(st);
            }
        }
        _ => None,
    }
}
