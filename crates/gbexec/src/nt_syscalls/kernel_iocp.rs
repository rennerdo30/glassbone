//! Threads that the kernel wants: worker factories need them, and other programs start threads here. A thread of the loader
//! waits for that and starts them. Windows itself gives the entry point and does the work.

use crate::runtime::{GB_FD, TRACE_SYSCALLS, ioctl};
use glassbone_uapi::{
    GB_WORKER_ARM, GB_WORKER_DROP, GB_WORKER_HELD, GB_WORKER_HOLD, GB_WORKER_JOIN, GB_WORKER_WAIT,
    GLASSBONE_IOC_WORKER_START, GbWorkerStart,
};
use std::io::{Error, ErrorKind, Write};
use std::sync::Mutex;
use std::sync::atomic::Ordering;
use std::thread::JoinHandle;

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
