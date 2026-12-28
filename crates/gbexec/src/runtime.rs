//! Shared runtime primitives for `gbexec`: SUD selector guard, `/dev/glassbone`
//! NT 10.0 syscall bridge, virtual memory handlers, process heap, and UTF-16 helpers.

use core::cell::Cell;
use core::ffi::c_void;
use core::sync::atomic::{AtomicI32, AtomicU8, AtomicU32, AtomicU64, Ordering};
use glassbone_uapi::{
    GB_HANDLE_KIND_NONE, GB_HANDLE_OP_CLOSE, GB_HANDLE_OP_QUERY, GB_HANDLE_OP_RESERVE,
    GB_HANDLE_OP_RESERVE_IN, GB_SERVICE_MAX_ARGS, GB_SERVICE_NAME_MAX, GB_W32_STATUS_CALLBACK,
    GLASSBONE_DEVICE_PATH, GLASSBONE_IOC_BOOT, GLASSBONE_IOC_HANDLE, GLASSBONE_IOC_LIST_DRIVERS,
    GLASSBONE_IOC_NT_SYSCALL, GLASSBONE_IOC_SERVICE_CALL, GLASSBONE_IOC_SERVICE_LOOKUP,
    GLASSBONE_IOC_W32_CALLBACK_RETURN, GLASSBONE_IOC_W32_SYSCALL, GLASSBONE_MAX_DRIVERS,
    GLASSBONE_MAX_WIN_PATH, GbBoot, GbDriverInfo, GbHandleOp, GbListDrivers, GbNtSyscall,
    GbServiceCall, GbServiceLookup, GbW32CallbackReturn, GbW32Syscall,
    STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER, STATUS_SUCCESS, STATUS_UNSUCCESSFUL,
    fixed_bytes_to_str, nt_success,
};
use glassbone_uapi::{
    GB_PRIVATE_ALLOCATE, GB_PRIVATE_COMMIT, GB_PRIVATE_DECOMMIT, GB_PRIVATE_MAY_FREE,
    GB_PRIVATE_PLACEHOLDER, GB_PRIVATE_PROTECT, GB_PRIVATE_RELEASE, GB_PRIVATE_RESERVE,
    GLASSBONE_IOC_PRIVATE_VM, GbPrivateVm,
};
use glassbone_uapi::{
    GB_USER_APC_COMPLETE_IO, GB_USER_APC_TAKE, GLASSBONE_IOC_USER_APC, GbUserApc,
};
use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use crate::{stacks, write_watch};

pub const PROT_READ: i32 = 1;
pub const PROT_WRITE: i32 = 2;
pub const PROT_EXEC: i32 = 4;
pub const MAP_PRIVATE: i32 = 0x02;
pub const MAP_FIXED: i32 = 0x10;
pub const MAP_ANONYMOUS: i32 = 0x20;
pub const MAP_32BIT: i32 = 0x40;
pub const MAP_FIXED_NOREPLACE: i32 = 0x10_0000;
pub const MAP_FAILED: *mut c_void = !0usize as *mut c_void;
pub const SYS_MODIFY_LDT: i64 = 154;

/// Encode a Linux `pid_t` (`>= 1`) into an authentic 4-byte-aligned Windows `PspCidTable`
/// process/thread ID (`linux_pid << 2`: System = 4, user processes/threads = 8, 12, 16, ...).
#[inline]
pub fn win_cid_from_linux(pid: u32) -> u32 {
    pid.wrapping_shl(2)
}

/// Decode a 4-byte-aligned Windows user process/thread ID back into its Linux `pid_t`.
/// Rejects System (4), Idle (0), and any unaligned ID.
#[inline]
pub fn linux_pid_from_win(cid: u32) -> Option<u32> {
    if cid >= 8 && (cid & 3) == 0 {
        Some(cid >> 2)
    } else {
        None
    }
}

/// Calling process's 4-byte-aligned Windows `UniqueProcessId`.
#[inline]
pub fn current_win_pid() -> u32 {
    win_cid_from_linux(unsafe { getpid() as u32 })
}

/// Linux task that owns this call's mm, including after the leader has exited.
#[inline]
pub(crate) fn linux_tid() -> i32 {
    const SYS_GETTID_NR: i64 = 186;
    unsafe { syscall(SYS_GETTID_NR) as i32 }
}

/// Calling thread's 4-byte-aligned Windows `UniqueThread`.
#[inline]
pub fn current_win_tid() -> u32 {
    win_cid_from_linux(linux_tid() as u32)
}

/// Private slots inside our 8KB TEB64 region (well past sizeof(TEB64) = 0x1838)
/// used in WoW64 mode to switch between Linux glibc TLS (`FS_BASE`), 32-bit `TEB32`
/// (`FS` LDT selector), and re-entrant 32<->64 Heaven's Gate bridge/callback stacks.
pub const TEB64_LINUX_FS_OFF: usize = 0x1F80;
pub const TEB64_WOW32_FS_SEL_OFF: usize = 0x1F88;
pub const TEB64_BRIDGE_RSP_OFF: usize = 0x1F90;

pub const SUD_ALLOW: u8 = 0;
pub const SUD_BLOCK: u8 = 1;

pub static GB_FD: AtomicI32 = AtomicI32::new(-1);
pub static SUD_SELECTOR: AtomicU8 = AtomicU8::new(SUD_ALLOW);
pub static TRACE_SYSCALLS: AtomicU8 = AtomicU8::new(0);
pub static MAIN_IMAGE_BASE: AtomicU64 = AtomicU64::new(0);
pub static WOW64_MODE: AtomicU8 = AtomicU8::new(0);
static NEXT_LDT_ENTRY: AtomicU32 = AtomicU32::new(1);
static LOW32_CURSOR: AtomicU64 = AtomicU64::new(0x1800_0000);

pub static PROCESS_ARGS: Mutex<Vec<String>> = Mutex::new(Vec::new());
pub static MAIN_EXE_PATH: Mutex<String> = Mutex::new(String::new());

// Only host teardown and first-touch fault handling need local extents.
// The kernel owns the NT allocation, commit and query records.
type VmRanges = BTreeMap<usize, (usize, u32)>;
static VM_RESERVATIONS: Mutex<VmRanges> = Mutex::new(BTreeMap::new());
const PAGE_GUARD: u32 = 0x100;

pub(crate) fn cut_ranges(
    map: &mut VmRanges,
    base: usize,
    end: usize,
    mut removed: impl FnMut(usize, usize),
) {
    while let Some((&start, &(limit, value))) = map.range(..end).next_back() {
        if limit <= base || base >= end {
            break;
        }
        map.remove(&start);
        if start < base {
            map.insert(start, (base, value));
        }
        if limit > end {
            map.insert(end, (limit, value));
        }
        removed(start.max(base), limit.min(end));
    }
}

pub(crate) fn host_protection(protect: u32) -> i32 {
    if protect & 0x100 != 0 {
        return 0;
    }
    match protect & 0xff {
        0x01 => 0,
        0x02 => PROT_READ,
        0x10 => PROT_EXEC,
        0x20 => PROT_READ | PROT_EXEC,
        0x40 | 0x80 => PROT_READ | PROT_WRITE | PROT_EXEC,
        _ => PROT_READ | PROT_WRITE,
    }
}

/// Tells the kernel about memory of a stack that the program did not ask for itself.
pub(crate) fn report_commit(base: usize, len: usize, protect: u32) {
    let _ = report_private(GB_PRIVATE_COMMIT, base, len, protect);
}

pub(crate) fn report_protection(base: usize, len: usize, protect: u32) {
    let _ = report_private(GB_PRIVATE_PROTECT, base, len, protect);
}

/// Records reserved memory for a stack.
pub(crate) fn track_stack(base: usize, len: usize, protect: u32) -> bool {
    let _mapping = mapping_guard();
    track_private(base, len, protect, GB_PRIVATE_RESERVE).is_ok()
}

/// Gives back the stack of an ended thread, unless the program has done that itself.
pub(crate) fn release_stack(base: usize, len: usize) {
    let _mapping = mapping_guard();
    if local_reservation(base) != Some((base, len)) {
        return;
    }
    untrack_vm_range(base, len);
    unsafe { munmap(base as *mut c_void, len) };
    stacks::released(base);
}

/// The calling thread's TEB, or 0
#[inline]
pub(crate) fn current_teb() -> u64 {
    let base: u64;
    unsafe {
        core::arch::asm!("rdgsbase {}", out(reg) base, options(nostack, preserves_flags));
    }
    base
}

/// What a new Windows thread begins with
#[derive(Clone, Copy, Default)]
pub struct ThreadStart {
    pub routine: u64,
    pub argument: u64,
    pub suspended: bool,
    /// From the kernel, if it asked for the thread
    pub ticket: Option<u64>,
    pub stack: stacks::Size,
}

type ThreadSpawnFn = fn(ThreadStart) -> Option<u32>;

static THREAD_SPAWN_FN: Mutex<Option<ThreadSpawnFn>> = Mutex::new(None);

thread_local! {
    static SUD_ACTIVE_ON_THREAD: Cell<bool> = const { Cell::new(false) };
    static THREAD_SUD_PTR: Cell<*const AtomicU8> = const { Cell::new(core::ptr::null()) };
}

pub fn mark_sud_active_on_current_thread(active: bool) {
    SUD_ACTIVE_ON_THREAD.with(|c| c.set(active));
}

pub fn set_thread_sud_ptr(ptr: *const AtomicU8) {
    THREAD_SUD_PTR.with(|c| c.set(ptr));
}

#[inline]
pub fn sud_set(val: u8) {
    let p = THREAD_SUD_PTR.with(|c| c.get());
    if !p.is_null() {
        unsafe { (*p).store(val, Ordering::Release) };
    } else {
        SUD_SELECTOR.store(val, Ordering::Release);
    }
}

#[inline]
pub fn sud_swap(val: u8) -> u8 {
    let p = THREAD_SUD_PTR.with(|c| c.get());
    if !p.is_null() {
        unsafe { (*p).swap(val, Ordering::AcqRel) }
    } else {
        SUD_SELECTOR.swap(val, Ordering::AcqRel)
    }
}

pub fn register_thread_spawner(spawn_fn: ThreadSpawnFn) {
    if let Ok(mut g) = THREAD_SPAWN_FN.lock() {
        *g = Some(spawn_fn);
    }
}

pub fn spawn_thread(start: ThreadStart) -> Option<u32> {
    let f = (*THREAD_SPAWN_FN.lock().ok()?)?;
    f(start)
}

unsafe extern "C" {
    pub fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: i32,
        flags: i32,
        fd: i32,
        off: i64,
    ) -> *mut c_void;
    pub fn munmap(addr: *mut c_void, len: usize) -> i32;
    pub fn mprotect(addr: *mut c_void, len: usize, prot: i32) -> i32;
    pub fn ioctl(fd: i32, request: u64, ...) -> i32;
    pub fn prctl(option: i32, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> i32;
    pub fn syscall(num: i64, ...) -> i64;
    pub fn getpid() -> i32;
    pub fn _exit(status: i32) -> !;
}

#[inline]
pub fn rdfsbase_raw() -> u64 {
    let val: u64;
    unsafe {
        core::arch::asm!("rdfsbase {}", out(reg) val, options(nostack, preserves_flags));
    }
    val
}

#[inline]
pub fn wrfsbase_raw(val: u64) {
    unsafe {
        core::arch::asm!("wrfsbase {}", in(reg) val, options(nostack, preserves_flags));
    }
}

#[inline]
pub fn write_fs_sel(sel: u16) {
    unsafe {
        core::arch::asm!("mov fs, {:x}", in(reg) sel, options(nostack, preserves_flags));
    }
}

#[inline]
fn read_gs_u64(off: usize) -> u64 {
    let val: u64;
    unsafe {
        core::arch::asm!(
            "mov {}, gs:[{}]",
            out(reg) val,
            in(reg) off,
            options(nostack, readonly, preserves_flags)
        );
    }
    val
}

/// Allocate 64KB-aligned memory strictly below 2GB (`< 0x7E00_0000`) for WoW64 32-bit images,
/// PEB32, TEB32, 32-bit stacks, and `NtAllocateVirtualMemory(ZeroBits != 0)` calls.
pub fn alloc_low32_pages(size: usize, prefer: usize, prot: i32) -> Option<*mut u8> {
    /// 32-bit DLLs have the same address in all programs if it is free (kernel/nt_image.c). They
    /// begin here, and other memory stays below as long as there is room.
    const SHARED_DLLS: usize = 0x5000_0000;
    let aligned = ((size.max(4096)) + 0xFFFF) & !0xFFFF;
    let limit = 0x7E00_0000usize;
    if prefer >= 0x0001_0000 && prefer.checked_add(aligned).is_some_and(|e| e <= limit) {
        let p = prefer & !0xFFFF;
        let m = unsafe {
            mmap(
                p as *mut c_void,
                aligned,
                prot,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                -1,
                0,
            )
        };
        if m != MAP_FAILED && (m as usize) == p {
            return Some(m as *mut u8);
        }
        if m != MAP_FAILED {
            unsafe { munmap(m, aligned) };
        }
    }
    for _ in 0..4096 {
        let cur = LOW32_CURSOR.fetch_add((aligned as u64).max(0x10000), Ordering::Relaxed) as usize;
        if cur.checked_add(aligned).is_none_or(|e| e > SHARED_DLLS) {
            LOW32_CURSOR.store(0x1800_0000, Ordering::Relaxed);
            break;
        }
        let m = unsafe {
            mmap(
                cur as *mut c_void,
                aligned,
                prot,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                -1,
                0,
            )
        };
        if m != MAP_FAILED && (m as usize) == cur {
            return Some(m as *mut u8);
        }
        if m != MAP_FAILED {
            unsafe { munmap(m, aligned) };
        }
    }
    let m = unsafe {
        mmap(
            core::ptr::null_mut(),
            aligned + 0x10000,
            prot,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_32BIT,
            -1,
            0,
        )
    };
    if m == MAP_FAILED {
        return None;
    }
    let raw = m as usize;
    let al = (raw + 0xFFFF) & !0xFFFF;
    if al > raw {
        unsafe { munmap(m, al - raw) };
    }
    let tail_start = al + aligned;
    let tail_end = raw + aligned + 0x10000;
    if tail_end > tail_start {
        unsafe { munmap(tail_start as *mut c_void, tail_end - tail_start) };
    }
    if al + aligned <= 0xFFFF_0000 {
        Some(al as *mut u8)
    } else {
        unsafe { munmap(al as *mut c_void, aligned) };
        None
    }
}

/// Allocate a 32-bit LDT data segment pointing to `teb32_addr` and return its `FS` selector.
/// Descriptors of ended threads
static FREE_LDT_ENTRIES: Mutex<Vec<u32>> = Mutex::new(Vec::new());

/// The calling thread does not use the selector any more.
pub fn free_teb32_ldt(selector: u16) {
    FREE_LDT_ENTRIES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(u32::from(selector) >> 3);
}

pub fn alloc_teb32_ldt(teb32_addr: u32) -> Option<u16> {
    #[repr(C)]
    struct UserDesc {
        entry_number: u32,
        base_addr: u32,
        limit: u32,
        flags: u32,
    }
    let freed = FREE_LDT_ENTRIES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .pop();
    let slot = freed.unwrap_or_else(|| NEXT_LDT_ENTRY.fetch_add(1, Ordering::Relaxed));
    if slot >= 8190 {
        return None;
    }
    let desc = UserDesc {
        entry_number: slot,
        base_addr: teb32_addr,
        limit: 0x0FFF,
        // seg_32bit (bit 0) | useable (bit 6) = 0x41
        flags: 0x41,
    };
    let rc = unsafe {
        syscall(
            SYS_MODIFY_LDT,
            1i64,
            &desc as *const UserDesc as usize,
            core::mem::size_of::<UserDesc>(),
        )
    };
    if rc == 0 {
        Some(((slot.wrapping_shl(3)) | 7) as u16)
    } else {
        None
    }
}

thread_local! {
    /// Where the registers of the Windows program are while the loader works for this thread (`nt_pause.c`)
    static FRAME: Cell<u64> = const { Cell::new(0) };
    /// The thread was to stand still while it was in a display driver of the loader.
    static PAUSE_LATER: Cell<bool> = const { Cell::new(false) };
}

pub const PAUSE_MASK: u64 = 1 << (glassbone_uapi::GB_PAUSE_SIGNAL - 1);

pub fn set_frame(address: u64) {
    FRAME.set(address);
}

/// Until this the kernel does not send [`glassbone_uapi::GB_PAUSE_SIGNAL`].
fn register_frame() {
    let _ = thread_operation(
        glassbone_uapi::GB_HANDLE_OP_REGISTER_FRAME,
        FRAME.with(Cell::as_ptr) as u64,
    );
}

pub fn pause_later() {
    PAUSE_LATER.set(true);
}

const STATUS_KERNEL_APC: i32 = 0x100;

/// Stands still in the handler of the signal, until the thread may go on. Does not come back if somebody ends the
/// thread. With `frame` 0 only this is asked.
pub fn stand_still(frame: u64) {
    const STATUS_THREAD_IS_TERMINATING: i32 = 0xc000_004bu32 as i32;
    loop {
        let mut op = GbHandleOp {
            op: glassbone_uapi::GB_HANDLE_OP_PAUSE,
            handle: frame,
            ..Default::default()
        };
        let fd = GB_FD.load(Ordering::Acquire);
        if fd < 0 || unsafe { ioctl(fd, glassbone_uapi::GLASSBONE_IOC_HANDLE, &mut op) } != 0 {
            return;
        }
        match op.nt_status {
            STATUS_KERNEL_APC => {}
            STATUS_THREAD_IS_TERMINATING => crate::nt_syscalls::end_this_thread(op.kind),
            _ => return,
        }
    }
}

/// Where the CONTEXT is with which this thread will begin, for others that look at it while it is held.
pub fn register_first_context(address: u64) {
    let _ = thread_operation(glassbone_uapi::GB_HANDLE_OP_FIRST_CONTEXT, address);
}

pub struct SudGuard(u8, bool, bool);

impl SudGuard {
    #[inline]
    pub fn enter() -> Self {
        let restore_wow_fs = if WOW64_MODE.load(Ordering::Relaxed) != 0 {
            let linux_fs = read_gs_u64(TEB64_LINUX_FS_OFF);
            if linux_fs != 0 && rdfsbase_raw() != linux_fs {
                wrfsbase_raw(linux_fs);
                true
            } else {
                false
            }
        } else {
            false
        };
        let active = SUD_ACTIVE_ON_THREAD.with(|c| c.get());
        if active {
            let prev = sud_swap(SUD_ALLOW);
            Self(prev, true, restore_wow_fs)
        } else {
            Self(SUD_ALLOW, false, restore_wow_fs)
        }
    }
}

impl Drop for SudGuard {
    #[inline]
    fn drop(&mut self) {
        if self.1 {
            sud_set(self.0);
            // Back in the Windows program, as far as the handler can tell.
            if self.0 == SUD_BLOCK && PAUSE_LATER.replace(false) {
                unsafe { crate::gb_pause_myself() };
            }
        }
        if self.2 {
            let sel = read_gs_u64(TEB64_WOW32_FS_SEL_OFF) as u16;
            if sel != 0 {
                write_fs_sel(sel);
            }
        }
    }
}

pub fn invoke_kernel_nt_syscall(ssn: u32, args: [u64; 11]) -> i32 {
    let fd = GB_FD.load(Ordering::Relaxed);
    if fd < 0 {
        return STATUS_UNSUCCESSFUL;
    }
    let mut req = GbNtSyscall {
        ssn,
        nt_status: 0,
        args,
    };
    let rc = unsafe { ioctl(fd, GLASSBONE_IOC_NT_SYSCALL, &mut req) };
    if rc < 0 {
        STATUS_UNSUCCESSFUL
    } else {
        req.nt_status
    }
}

/// Active only after win32k registered its kernel dispatch table.
pub fn kernel_win32k_active() -> bool {
    static ACTIVE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ACTIVE.get_or_init(|| {
        let mut owned_file = None;
        let fd = {
            let cur = GB_FD.load(Ordering::Acquire);
            if cur >= 0 {
                cur
            } else {
                use std::os::fd::AsRawFd;
                let path = GLASSBONE_DEVICE_PATH.trim_end_matches('\0');
                let Ok(f) = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(path)
                else {
                    return false;
                };
                let raw = f.as_raw_fd();
                owned_file = Some(f);
                raw
            }
        };
        let zero_drv = GbDriverInfo {
            driver_id: 0,
            image_size: 0,
            image_base: 0,
            entry_point: 0,
            alloc_count: 0,
            flags: 0,
            name: [0; 128],
            device_name: [0; 128],
        };
        let mut resp = GbListDrivers {
            count: GLASSBONE_MAX_DRIVERS as u32,
            reserved: 0,
            drivers: [zero_drv; GLASSBONE_MAX_DRIVERS],
        };
        let rc = unsafe { ioctl(fd, GLASSBONE_IOC_LIST_DRIVERS, &mut resp) };
        drop(owned_file);
        if rc < 0 {
            return false;
        }
        let n = (resp.count as usize).min(GLASSBONE_MAX_DRIVERS);
        resp.drivers[..n]
            .iter()
            .any(|d| fixed_bytes_to_str(&d.name).eq_ignore_ascii_case("win32k.sys"))
    })
}

/// Outcome of a Ring-0 Win32k (`0x1000+`) syscall or callback return.
pub enum W32SyscallResult {
    Done(u64),
    Callback {
        token: u64,
        api_num: u32,
        in_len: u32,
    },
}

/// Forward a Win32k (`0x1000+`) syscall to Microsoft's `win32k.sys` loaded in `glassbone.ko`.
/// When `cb_buf_ptr != 0`, `win32k` may suspend mid-call via `KeUserModeCallback` and return
/// `W32SyscallResult::Callback` so `gbexec` runs `ntdll!KiUserCallbackDispatcher` on the
/// caller's stack and resumes via `invoke_kernel_w32_callback_return`.
pub fn invoke_kernel_w32_syscall(
    ssn: u32,
    args: [u64; GB_SERVICE_MAX_ARGS],
    cb_buf_ptr: u64,
    cb_buf_cap: u32,
) -> Option<W32SyscallResult> {
    let fd = GB_FD.load(Ordering::Acquire);
    if fd < 0 {
        return None;
    }
    let mut req = GbW32Syscall {
        ssn,
        nargs: GB_SERVICE_MAX_ARGS as u32,
        ret: 0,
        args,
        cb_buf_ptr,
        cb_buf_cap,
        cb_state: 0,
        cb_token: 0,
        cb_api_num: 0,
        cb_in_len: 0,
        ..Default::default()
    };
    let rc = unsafe { ioctl(fd, GLASSBONE_IOC_W32_SYSCALL, &mut req) };
    if rc != 0 {
        return None;
    }
    note_user_apc(req.user_apc);
    if req.cb_state == GB_W32_STATUS_CALLBACK {
        Some(W32SyscallResult::Callback {
            token: req.cb_token,
            api_num: req.cb_api_num,
            in_len: req.cb_in_len,
        })
    } else {
        Some(W32SyscallResult::Done(req.ret))
    }
}

/// Complete `ntdll!NtCallbackReturn` for a suspended Ring-0 `win32k` `KeUserModeCallback`.
pub fn invoke_kernel_w32_callback_return(
    cb_token: u64,
    out_buf_ptr: u64,
    out_len: u32,
    cb_status: i32,
    cb_buf_ptr: u64,
    cb_buf_cap: u32,
) -> Option<W32SyscallResult> {
    let fd = GB_FD.load(Ordering::Acquire);
    if fd < 0 {
        return None;
    }
    let mut req = GbW32CallbackReturn {
        cb_token,
        out_buf_ptr,
        out_len,
        cb_status,
        cb_buf_ptr,
        cb_buf_cap,
        cb_state: 0,
        ret: 0,
        cb_api_num: 0,
        cb_in_len: 0,
        ..Default::default()
    };
    let rc = unsafe { ioctl(fd, GLASSBONE_IOC_W32_CALLBACK_RETURN, &mut req) };
    if rc != 0 {
        return None;
    }
    note_user_apc(req.user_apc);
    if req.cb_state == GB_W32_STATUS_CALLBACK {
        Some(W32SyscallResult::Callback {
            token: cb_token,
            api_num: req.cb_api_num,
            in_len: req.cb_in_len,
        })
    } else {
        Some(W32SyscallResult::Done(req.ret))
    }
}

/* ---- The kernel's handle table (docs/KERNEL.md, K1) ---- */

/// OBJ_INHERIT
const OBJ_INHERIT: u32 = 0x2;

fn kernel_handle_op(op: &mut GbHandleOp) -> Option<()> {
    let fd = GB_FD.load(Ordering::Acquire);
    if fd < 0 {
        return None;
    }
    let rc = unsafe { ioctl(fd, GLASSBONE_IOC_HANDLE, op as *mut GbHandleOp) };
    if rc != 0 || (!nt_success(op.nt_status) && op.op != GB_HANDLE_OP_CLOSE) {
        eprintln!(
            "[gbexec-handle] op {} handle {:#x} pid {} failed: rc={rc} status={:#x}",
            op.op, op.handle, op.target_pid, op.nt_status as u32
        );
    }
    (rc == 0 && nt_success(op.nt_status)).then_some(())
}

/// Reserves an entry of this process's kernel handle table for an object gbexec implements,
/// at `at` (0: any free value). `None` when the kernel is not attached (unit tests) or the
/// value is taken.
pub fn kernel_reserve_handle(at: u64, inherit: bool) -> Option<u64> {
    let mut op = GbHandleOp {
        op: GB_HANDLE_OP_RESERVE,
        handle: at,
        attributes: if inherit { OBJ_INHERIT } else { 0 },
        ..Default::default()
    };
    kernel_handle_op(&mut op).map(|()| op.handle)
}

/// Reserves an entry in another process's handle table (handle duplication into it).
pub fn kernel_reserve_handle_in(pid: u32) -> Option<u64> {
    let mut op = GbHandleOp {
        op: GB_HANDLE_OP_RESERVE_IN,
        target_pid: pid,
        ..Default::default()
    };
    kernel_handle_op(&mut op).map(|()| op.handle)
}

/// Closes an entry of the kernel handle table; returns the entry's kind (`GB_HANDLE_KIND_*`),
/// `None` when the kernel holds no such handle.
pub fn kernel_close_handle(h: u64) -> Option<u32> {
    try_close_kernel_handle(h).ok()
}

pub fn try_close_kernel_handle(h: u64) -> Result<u32, i32> {
    let mut op = GbHandleOp {
        op: GB_HANDLE_OP_CLOSE,
        handle: h,
        ..Default::default()
    };
    kernel_handle_op(&mut op).map(|()| op.kind).ok_or({
        if op.nt_status == 0 {
            crate::nt_syscalls::STATUS_INVALID_HANDLE
        } else {
            op.nt_status
        }
    })
}

/// The kind of an entry of this process's kernel handle table (`GB_HANDLE_KIND_*`);
/// `GB_HANDLE_KIND_NONE` when the kernel is not attached.
pub fn kernel_handle_kind(h: u64) -> u32 {
    let fd = GB_FD.load(Ordering::Acquire);
    if fd < 0 {
        return GB_HANDLE_KIND_NONE;
    }
    let mut op = GbHandleOp {
        op: GB_HANDLE_OP_QUERY,
        handle: h,
        ..Default::default()
    };
    let rc = unsafe { ioctl(fd, GLASSBONE_IOC_HANDLE, &mut op) };
    if rc == 0 {
        op.kind
    } else {
        GB_HANDLE_KIND_NONE
    }
}

/* ---- System services of the kernel (docs/KERNEL.md) ---- */

static KERNEL_SERVICES: Mutex<Option<HashMap<String, Option<u32>>>> = Mutex::new(None);

/// The kernel's id of the system service `name`, `None` when the kernel does not provide it.
pub fn kernel_service(name: &str) -> Option<u32> {
    let fd = GB_FD.load(Ordering::Acquire);
    if fd < 0 {
        return None;
    }
    let mut guard = KERNEL_SERVICES.lock().ok()?;
    let cache = guard.get_or_insert_with(HashMap::new);
    if let Some(id) = cache.get(name) {
        return *id;
    }
    let mut req = GbServiceLookup {
        name: [0; GB_SERVICE_NAME_MAX],
        service: -1,
        reserved: 0,
    };
    let bytes = name.as_bytes();
    let n = bytes.len().min(GB_SERVICE_NAME_MAX - 1);
    req.name[..n].copy_from_slice(&bytes[..n]);
    let rc = unsafe { ioctl(fd, GLASSBONE_IOC_SERVICE_LOOKUP, &mut req) };
    let id = (rc == 0 && req.service >= 0).then_some(req.service as u32);
    cache.insert(name.to_string(), id);
    id
}

/// Calls a system service of the kernel in this thread with up to 17 arguments.
pub fn kernel_service_call_slice(id: u32, args: &[u64]) -> i32 {
    kernel_service_reply(id, args).nt_status
}

/// Only consume reply arguments after an exact success. In particular the
/// termination disposition is kernel output and never comes from the caller.
pub fn kernel_service_reply(id: u32, args: &[u64]) -> GbServiceCall {
    let fd = GB_FD.load(Ordering::Acquire);
    let mut req = GbServiceCall {
        service: id,
        ..Default::default()
    };
    let n = args.len().min(GB_SERVICE_MAX_ARGS);
    req.args[..n].copy_from_slice(&args[..n]);
    let rc = unsafe { ioctl(fd, GLASSBONE_IOC_SERVICE_CALL, &mut req) };
    if rc != 0 {
        req.nt_status = STATUS_UNSUCCESSFUL;
    } else {
        note_user_apc(req.user_apc);
        // The wait ended early, perhaps because somebody ends this thread.
        if req.nt_status == STATUS_KERNEL_APC {
            stand_still(0);
        }
    }
    req
}

/// The Windows program of a process, from its Linux name (`unknown` when it is gone).
pub fn program_name(pid: u32) -> String {
    std::fs::read_to_string(format!("/proc/{pid}/comm")).map_or_else(
        |_| "unknown".to_string(),
        |name| name.trim_end().to_string(),
    )
}

/// Logs a rare event of this process: failed starts, error exits, ending another process.
pub fn log_process_event(event: &str) {
    let pid = std::process::id();
    let uptime = std::fs::read_to_string("/proc/uptime").unwrap_or_default();
    let seconds = uptime.split('.').next().unwrap_or("?");
    eprintln!(
        "[gbexec-proc] {seconds}s {} ({pid}) {event}",
        program_name(pid)
    );
}

/* ---- User APCs: the kernel owns the queues ---- */

const STATUS_USER_APC: i32 = 0x0000_00C0;

thread_local! {
    static USER_APC_DUE: Cell<bool> = const { Cell::new(false) };
}

fn note_user_apc(due: u32) {
    if due != 0 {
        USER_APC_DUE.set(true);
    }
}

/// Whether the kernel reported an APC to run before this system call returns.
pub fn take_user_apc_due() -> bool {
    USER_APC_DUE.replace(false)
}

/// Makes this thread's queued APCs due, as an alertable wait does. False when there is none.
pub fn test_alert() -> bool {
    kernel_service("NtTestAlert").is_some_and(|id| kernel_service_reply(id, &[]).user_apc != 0)
}

fn user_apc_operation(mut request: GbUserApc) -> Option<GbUserApc> {
    let fd = GB_FD.load(Ordering::Acquire);
    (fd >= 0 && unsafe { ioctl(fd, GLASSBONE_IOC_USER_APC, &mut request) } == 0).then_some(request)
}

/// Takes the APC that is due out of this thread's queue.
pub fn take_user_apc() -> Option<GbUserApc> {
    user_apc_operation(GbUserApc {
        op: GB_USER_APC_TAKE,
        ..Default::default()
    })
    .filter(|apc| apc.nt_status == STATUS_USER_APC)
}

/// Queues `PIO_APC_ROUTINE(context, iosb, 0)` for the thread that issued a request.
pub fn complete_io_apc(thread_id: u32, routine: u64, context: u64, iosb: u64) {
    let _ = user_apc_operation(GbUserApc {
        op: GB_USER_APC_COMPLETE_IO,
        thread_id,
        routine,
        args: [context, iosb, 0],
        ..Default::default()
    });
}

fn thread_operation(kind: u32, teb: u64) -> i32 {
    let mut op = GbHandleOp {
        op: kind,
        handle: teb,
        nt_status: STATUS_UNSUCCESSFUL,
        ..Default::default()
    };
    let fd = GB_FD.load(Ordering::Acquire);
    if fd < 0 || unsafe { ioctl(fd, GLASSBONE_IOC_HANDLE, &mut op) } != 0 {
        return STATUS_UNSUCCESSFUL;
    }
    op.nt_status
}

pub fn kernel_register_thread(teb: u64) -> Result<(), i32> {
    match thread_operation(glassbone_uapi::GB_HANDLE_OP_REGISTER_THREAD, teb) {
        0 => {
            register_frame();
            Ok(())
        }
        status => Err(status),
    }
}

/// Waits until the first thread of a new program is held at its start.
pub fn kernel_await_start(thread: u64) -> i32 {
    thread_operation(glassbone_uapi::GB_HANDLE_OP_AWAIT_START, thread)
}

/// A table or file that all programs share (`GB_SYSTEM_DATA_*`), and its size
pub fn system_data(kind: u32, number: u32) -> Option<(std::fs::File, usize)> {
    use std::os::fd::FromRawFd;
    let mut request = glassbone_uapi::GbSystemData {
        kind,
        number,
        fd: -1,
        size: 0,
    };
    let fd = GB_FD.load(Ordering::Acquire);
    if fd < 0
        || unsafe { ioctl(fd, glassbone_uapi::GLASSBONE_IOC_SYSTEM_DATA, &mut request) } != 0
        || request.fd < 0
    {
        return None;
    }
    let file = unsafe { std::fs::File::from_raw_fd(request.fd) };
    Some((file, request.size as usize))
}

/// The same, mapped where 32-bit code can reach it: its address and size
pub fn map_system_data(kind: u32, number: u32) -> Option<(u64, usize)> {
    use std::os::fd::AsRawFd;
    const MAP_SHARED: i32 = 0x01;
    let (file, size) = system_data(kind, number)?;
    let at = alloc_low32_pages(size, 0, PROT_READ)?;
    let mapped = unsafe {
        mmap(
            at as *mut c_void,
            size,
            PROT_READ,
            MAP_SHARED | MAP_FIXED,
            file.as_raw_fd(),
            0,
        )
    };
    (mapped != MAP_FAILED).then_some((mapped as u64, size))
}

/// The TEB of an ended thread, for a new one. It still has the old contents.
pub fn kernel_take_teb() -> Option<*mut u8> {
    let mut op = GbHandleOp {
        op: glassbone_uapi::GB_HANDLE_OP_TAKE_TEB,
        nt_status: STATUS_UNSUCCESSFUL,
        ..Default::default()
    };
    let fd = GB_FD.load(Ordering::Acquire);
    let done = fd >= 0 && unsafe { ioctl(fd, GLASSBONE_IOC_HANDLE, &mut op) } == 0;
    (done && op.nt_status == STATUS_SUCCESS && op.handle != 0).then_some(op.handle as *mut u8)
}

pub fn kernel_wait_rundown() -> i32 {
    thread_operation(glassbone_uapi::GB_HANDLE_OP_WAIT_RUNDOWN, 0)
}

/// Calls a system service of the kernel in this thread with the system call's arguments.
pub fn kernel_service_call(id: u32, args: &[u64; 11]) -> i32 {
    kernel_service_call_slice(id, args)
}

/// The Linux path of the installation the kernel booted on, `None` when it did not boot.
pub fn kernel_boot_root() -> Option<String> {
    const STATUS_OBJECT_NAME_COLLISION: i32 = 0xC000_0035u32 as i32;
    let fd = GB_FD.load(Ordering::Acquire);
    if fd < 0 {
        return None;
    }
    let mut req = GbBoot {
        system_root: [0; GLASSBONE_MAX_WIN_PATH],
        import_journal: [0; GLASSBONE_MAX_WIN_PATH],
        nt_status: 0,
        hives_loaded: 0,
        records_replayed: 0,
        records_imported: 0,
    };
    let rc = unsafe { ioctl(fd, GLASSBONE_IOC_BOOT, &mut req) };
    if rc != 0 || req.nt_status != STATUS_OBJECT_NAME_COLLISION || req.hives_loaded != 5 {
        return None;
    }
    let end = req
        .system_root
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(GLASSBONE_MAX_WIN_PATH);
    Some(String::from_utf8_lossy(&req.system_root[..end]).into_owned())
}

pub unsafe fn handle_nt_alloc_vm(args: &[u64; 11]) -> i32 {
    unsafe { handle_nt_alloc_vm_aligned(args, 0x10000) }
}

fn report_private(op: u32, base: usize, len: usize, protect: u32) -> Result<(), i32> {
    let request = GbPrivateVm {
        base: base as u64,
        size: len as u64,
        op,
        protect: protect & 0x1ff,
    };
    let fd = GB_FD.load(Ordering::Acquire);
    if unsafe { ioctl(fd, GLASSBONE_IOC_PRIVATE_VM, &request) } == 0 {
        return Ok(());
    }
    let errno = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
    match errno {
        1 => Err(crate::nt_syscalls::STATUS_INVALID_PAGE_PROTECTION),
        16 => Err(crate::nt_syscalls::STATUS_UNABLE_TO_DELETE_SECTION),
        // The native loader also protects pre-existing bootstrap, image
        // and other mappings that do not have a private allocation record.
        2 if !matches!(
            op,
            GB_PRIVATE_RESERVE | GB_PRIVATE_ALLOCATE | GB_PRIVATE_PLACEHOLDER
        ) =>
        {
            Ok(())
        }
        12 | 28 => Err(STATUS_INSUFFICIENT_RESOURCES),
        22 => Err(STATUS_INVALID_PARAMETER),
        25 | 95 => Err(crate::nt_syscalls::STATUS_NOT_IMPLEMENTED),
        _ => Err(STATUS_UNSUCCESSFUL),
    }
}

/// The pages that were written since: `NtGetWriteWatch` and `NtResetWriteWatch`
pub unsafe fn handle_nt_write_watch(name: &str, args: &[u64; 11]) -> i32 {
    let own = is_current_process_handle(args[0]);
    if name == "NtGetWriteWatch" {
        unsafe { write_watch::get(args, own) }
    } else {
        write_watch::reset(args, own)
    }
}

pub fn untrack_vm_range(base: usize, len: usize) {
    write_watch::end(base, len);
    if let Ok(mut map) = VM_RESERVATIONS.lock() {
        cut_ranges(&mut map, base, base.saturating_add(len), |lo, hi| {
            let _ = report_private(GB_PRIVATE_RELEASE, lo, hi - lo, 0);
        });
    }
    stacks::set_guards(base, len, 0);
}

// Serialize launcher-side replacement and release with the guarded image
// ioctl. Independent changes are also observed by the kernel's mm notifiers.
pub fn mapping_guard() -> std::sync::MutexGuard<'static, ()> {
    static MAPPING: Mutex<()> = Mutex::new(());
    MAPPING.lock().unwrap_or_else(|poison| poison.into_inner())
}

pub fn exact_placeholder(base: usize, size: usize) -> bool {
    let Some(end) = base.checked_add(size) else {
        return false;
    };
    VM_RESERVATIONS
        .lock()
        .is_ok_and(|map| map.get(&base) == Some(&(end, GB_PRIVATE_PLACEHOLDER)))
}

fn local_reservation(page: usize) -> Option<(usize, usize)> {
    let map = VM_RESERVATIONS.lock().ok()?;
    let (&base, &(end, _)) = map.range(..=page).next_back()?;
    (page < end).then_some((base, end - base))
}

fn track_private(base: usize, len: usize, protect: u32, op: u32) -> Result<(), i32> {
    let end = base.checked_add(len).ok_or(STATUS_INVALID_PARAMETER)?;
    let mut map = VM_RESERVATIONS.lock().map_err(|_| STATUS_UNSUCCESSFUL)?;
    report_private(op, base, len, protect)?;
    cut_ranges(&mut map, base, end, |_, _| {});
    map.insert(base, (end, op));
    let guard = if op == GB_PRIVATE_ALLOCATE {
        protect
    } else {
        0
    };
    stacks::set_guards(base, len, guard);
    Ok(())
}

fn new_private(base: usize, len: usize, protect: u32, op: u32) -> Result<(), i32> {
    track_private(base, len, protect, op).inspect_err(|_| {
        unsafe { munmap(base as *mut c_void, len) };
    })
}

pub fn track_vm_reservation(base: usize, len: usize) {
    untrack_vm_range(base, len);
    let _ = track_private(base, len, 0x01, GB_PRIVATE_PLACEHOLDER);
}

fn update_private(op: u32, base: usize, len: usize, protect: u32) -> i32 {
    stacks::set_guards(base, len, protect);
    report_private(op, base, len, protect).map_or_else(|st| st, |_| STATUS_SUCCESS)
}

/// Find and reserve an aligned free region `[cand, cand + len)` strictly inside `[lo, hi]`
/// by scanning `/proc/thread-self/maps` gaps and mapping with `MAP_FIXED_NOREPLACE`.
pub fn alloc_vm_in_range(
    lo: usize,
    hi: usize,
    len: usize,
    align: usize,
    prot: i32,
) -> Option<usize> {
    let align = align.max(0x10000);
    if !align.is_power_of_two() || len == 0 {
        return None;
    }
    let min_addr = lo.max(0x10000);
    let max_addr = hi.min(0x7FFF_FFFE_FFFF);
    if min_addr >= max_addr || len > max_addr - min_addr {
        return None;
    }
    let maps = std::fs::read_to_string("/proc/thread-self/maps").ok()?;
    let mut cursor = (min_addr.saturating_add(align - 1)) & !(align - 1);
    for line in maps.lines() {
        let Some(range) = line.split_whitespace().next() else {
            continue;
        };
        let Some((s_hex, e_hex)) = range.split_once('-') else {
            continue;
        };
        let (Ok(vma_start), Ok(vma_end)) = (
            usize::from_str_radix(s_hex, 16),
            usize::from_str_radix(e_hex, 16),
        ) else {
            continue;
        };
        if vma_end <= cursor {
            continue;
        }
        if vma_start > cursor {
            let gap_end = vma_start.min(max_addr);
            if cursor.checked_add(len).is_some_and(|e| e <= gap_end) {
                let m = unsafe {
                    mmap(
                        cursor as *mut c_void,
                        len,
                        prot,
                        MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                        -1,
                        0,
                    )
                };
                if m != MAP_FAILED && (m as usize) == cursor {
                    return Some(cursor);
                }
                if m != MAP_FAILED {
                    unsafe { munmap(m, len) };
                }
            }
        }
        if vma_end >= max_addr {
            return None;
        }
        let next = (vma_end.saturating_add(align - 1)) & !(align - 1);
        if next > cursor {
            cursor = next;
        }
        if cursor >= max_addr {
            return None;
        }
    }
    if cursor.checked_add(len).is_some_and(|e| e <= max_addr) {
        let m = unsafe {
            mmap(
                cursor as *mut c_void,
                len,
                prot,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                -1,
                0,
            )
        };
        if m != MAP_FAILED && (m as usize) == cursor {
            return Some(cursor);
        }
        if m != MAP_FAILED {
            unsafe { munmap(m, len) };
        }
    }
    None
}

/// The pseudo handle, or an opened process handle that names this process.
fn is_current_process_handle(h: u64) -> bool {
    h == u64::MAX || h == 0xFFFF_FFFF || h == 0 || crate::nt_syscalls::process_handle_is_current(h)
}

// The kernel resolves a real process handle, verifies its grant and maps
// the target mm. A PID from a basic-info query cannot replace the handle.
fn private_vm(name: &str, args: &[u64; 11]) -> i32 {
    kernel_service(name).map_or(crate::nt_syscalls::STATUS_NOT_IMPLEMENTED, |id| {
        kernel_service_call(id, args)
    })
}

fn current_pseudo_handle(h: u64) -> bool {
    h == u64::MAX || h == 0xFFFF_FFFF
}

pub unsafe fn handle_nt_alloc_vm_aligned(args: &[u64; 11], req_align: usize) -> i32 {
    unsafe { handle_nt_alloc_vm_ex(args, req_align, 0, 0) }
}

pub unsafe fn handle_nt_alloc_vm_ex(
    args: &[u64; 11],
    req_align: usize,
    range_lo: usize,
    range_hi: usize,
) -> i32 {
    const MEM_RESERVE: u64 = 0x2000;
    const MEM_WRITE_WATCH: u64 = 0x20_0000;
    let watched = args[4] & MEM_WRITE_WATCH != 0 && current_pseudo_handle(args[0]);
    let mut request = *args;
    if watched && args[4] & MEM_RESERVE == 0 {
        // Windows takes this from 32-bit programs only.
        if WOW64_MODE.load(Ordering::Relaxed) == 0 {
            return STATUS_INVALID_PARAMETER;
        }
        request[4] |= MEM_RESERVE;
    }
    let status = unsafe { allocate_vm(&request, req_align, range_lo, range_hi) };
    if !watched || status != STATUS_SUCCESS {
        return status;
    }
    let (base, size) = unsafe { (*(args[1] as *const u64), *(args[3] as *const u64)) };
    if write_watch::begin(base as usize, size as usize) {
        return STATUS_SUCCESS;
    }
    const MEM_RELEASE: u64 = 0x8000;
    let mut whole = 0u64;
    let mut release = [0u64; 11];
    release[..4].copy_from_slice(&[u64::MAX, args[1], &raw mut whole as u64, MEM_RELEASE]);
    unsafe { handle_nt_free_vm(&release) };
    crate::nt_syscalls::STATUS_NOT_SUPPORTED
}

unsafe fn allocate_vm(args: &[u64; 11], req_align: usize, range_lo: usize, range_hi: usize) -> i32 {
    if !current_pseudo_handle(args[0]) {
        if req_align > 0x10000 || range_lo != 0 || range_hi != 0 {
            return crate::nt_syscalls::STATUS_NOT_IMPLEMENTED;
        }
        return private_vm("NtAllocateVirtualMemory", args);
    }
    let base_ptr = args[1] as *mut u64;
    let _mapping = mapping_guard();
    let size_ptr = args[3] as *mut u64;
    let alloc_type = args[4] as u32;
    let protect = args[5] as u32;
    if base_ptr.is_null() || size_ptr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let req_size = (unsafe { *size_ptr }) as usize;
    let hint_u64 = unsafe { *base_ptr };
    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        eprintln!(
            "[gbexec-vm] AllocVM(hint={hint_u64:#x}, size={req_size:#x}, type={alloc_type:#x}, prot={protect:#x}, align={req_align:#x}, range={range_lo:#x}..{range_hi:#x})"
        );
    }
    if req_size == 0
        || hint_u64 >= 0x7fff_ffff_0000
        || req_size as u64 > 0x7fff_ffff_0000 - hint_u64
    {
        return STATUS_INVALID_PARAMETER;
    }
    let aligned = (req_size + 4095) & !4095;
    let prot = host_protection(protect);
    const MEM_COMMIT: u32 = 0x1000;
    const MEM_RESERVE: u32 = 0x2000;
    const MEM_RESET: u32 = 0x0008_0000;
    const MEM_RESET_UNDO: u32 = 0x0100_0000;
    const MEM_RESERVE_PLACEHOLDER: u32 = 0x0004_0000;
    const MEM_REPLACE_PLACEHOLDER: u32 = 0x0000_4000;
    // Advisory discard/undo hints on already-committed memory: never remap or unmap!
    if (alloc_type & (MEM_RESET | MEM_RESET_UNDO)) != 0 {
        let page_base = (hint_u64 as usize) & !4095;
        let page_end = ((hint_u64 as usize) + req_size + 4095) & !4095;
        let len = page_end.saturating_sub(page_base).max(4096);
        if alloc_type & MEM_RESET != 0 {
            write_watch::forget(page_base, len);
        }
        unsafe {
            *base_ptr = page_base as u64;
            *size_ptr = len as u64;
        }
        return STATUS_SUCCESS;
    }
    // Commit-only on an already-reserved address: update protection in place.
    if hint_u64 != 0 && (alloc_type & MEM_COMMIT) != 0 && (alloc_type & MEM_RESERVE) == 0 {
        let page_base = (hint_u64 as usize) & !4095;
        let page_end = ((hint_u64 as usize) + req_size + 4095) & !4095;
        let len = page_end.saturating_sub(page_base).max(4096);
        if unsafe { mprotect(page_base as *mut c_void, len, prot) } != 0 {
            return 0xc0000018u32 as i32;
        }
        let st = update_private(GB_PRIVATE_COMMIT, page_base, len, protect);
        if st != STATUS_SUCCESS {
            return st;
        }
        unsafe {
            *base_ptr = page_base as u64;
            *size_ptr = len as u64;
        }
        return STATUS_SUCCESS;
    }

    let is_committed = (alloc_type & MEM_COMMIT) != 0
        || ((alloc_type & (MEM_RESERVE | MEM_RESERVE_PLACEHOLDER)) == 0);
    let map_prot = if is_committed { prot } else { 0 };
    let op = if is_committed {
        GB_PRIVATE_ALLOCATE
    } else if alloc_type & MEM_RESERVE_PLACEHOLDER != 0 {
        GB_PRIVATE_PLACEHOLDER
    } else {
        GB_PRIVATE_RESERVE
    };

    // Exact-address reservation when caller specifies a non-zero BaseAddress + MEM_RESERVE
    // (required by mimalloc / PartitionAlloc / tier0 aligned-segment allocators / ±2GB hooks).
    if hint_u64 != 0 && (alloc_type & (MEM_RESERVE | MEM_RESERVE_PLACEHOLDER)) != 0 {
        const STATUS_CONFLICTING_ADDRESSES: i32 = 0xC000_0018u32 as i32;
        let is_placeholder_replace = (alloc_type & MEM_REPLACE_PLACEHOLDER) != 0;
        let req_base = if is_placeholder_replace {
            (hint_u64 as usize) & !4095
        } else {
            (hint_u64 as usize) & !0xFFFF
        };
        let req_end = ((hint_u64 as usize)
            .saturating_add(req_size)
            .saturating_add(4095))
            & !4095;
        let map_len = req_end.saturating_sub(req_base).max(4096);
        let fix_flag = if is_placeholder_replace {
            if !exact_placeholder(req_base, map_len) {
                return STATUS_CONFLICTING_ADDRESSES;
            }
            MAP_FIXED
        } else {
            MAP_FIXED_NOREPLACE
        };
        let m = unsafe {
            mmap(
                req_base as *mut c_void,
                map_len,
                map_prot,
                MAP_PRIVATE | MAP_ANONYMOUS | fix_flag,
                -1,
                0,
            )
        };
        if m == MAP_FAILED || (m as usize) != req_base {
            if m != MAP_FAILED {
                unsafe { munmap(m, map_len) };
            }
            return STATUS_CONFLICTING_ADDRESSES;
        }
        if let Err(st) = new_private(req_base, map_len, protect, op) {
            return st;
        }
        unsafe {
            *base_ptr = req_base as u64;
            *size_ptr = map_len as u64;
        }
        return STATUS_SUCCESS;
    }

    let align = if req_align.is_power_of_two() && req_align >= 0x10000 {
        req_align.min(0x0400_0000)
    } else {
        0x10000
    };

    // Explicit [LowestStartingAddress, HighestEndingAddress] requirement from NtAllocateVirtualMemoryEx
    // (including ±2GB near-module allocations).
    if hint_u64 == 0 && (range_lo != 0 || range_hi != 0) {
        let lo = range_lo.max(0x10000);
        let hi = if range_hi != 0 {
            range_hi
        } else {
            0x7FFF_FFFE_FFFF
        };
        let Some(addr) = alloc_vm_in_range(lo, hi, aligned, align, map_prot) else {
            return STATUS_INSUFFICIENT_RESOURCES;
        };
        if let Err(st) = new_private(addr, aligned, protect, op) {
            return st;
        }
        unsafe {
            *base_ptr = addr as u64;
            *size_ptr = aligned as u64;
        }
        return STATUS_SUCCESS;
    }

    // When ZeroBits != 0 (e.g. WoW64 32-bit allocations with ZeroBits = 0x7FFFFFFF or 32..34),
    // respect the upper address limit so 32-bit / truncated pointers never overflow.
    // A WoW64 process's own 64-bit allocations (ZeroBits = 0: wow64.dll, 64-bit ntdll heaps)
    // also land low, MEM_TOP_DOWN included (Windows tops a WoW64 process out below the
    // 32-bit limit), because wow64 keeps 32-bit copies of them. Only reservations too large
    // for the low window (e.g. the 4 GB + 128 KB one at WoW64 init) are placed high.
    let zero_bits = args[2];
    let wow64_default =
        zero_bits == 0 && WOW64_MODE.load(Ordering::Relaxed) != 0 && aligned <= 0x4000_0000;
    if hint_u64 == 0 && (zero_bits != 0 || wow64_default) {
        let max_limit: usize = if wow64_default {
            0x7E00_0000
        } else if zero_bits >= 0x1_0000 {
            (zero_bits as usize).min(0x7FFF_FFFE_FFFF)
        } else if zero_bits < 48 {
            ((1u64 << (64 - zero_bits)) - 1) as usize
        } else {
            0x7E00_0000
        };
        if max_limit <= 0x8000_0000 && align <= 0x10000 {
            let Some(low) = alloc_low32_pages(aligned, 0, map_prot) else {
                return STATUS_INSUFFICIENT_RESOURCES;
            };
            let low_aligned = ((aligned) + 0xFFFF) & !0xFFFF;
            if low_aligned > aligned {
                unsafe { munmap(low.add(aligned) as *mut c_void, low_aligned - aligned) };
            }
            if let Err(st) = new_private(low as usize, aligned, protect, op) {
                return st;
            }
            unsafe {
                *base_ptr = low as u64;
                *size_ptr = aligned as u64;
            }
            return STATUS_SUCCESS;
        }
        if let Some(addr) = alloc_vm_in_range(0x10000, max_limit, aligned, align, map_prot) {
            if let Err(st) = new_private(addr, aligned, protect, op) {
                return st;
            }
            unsafe {
                *base_ptr = addr as u64;
                *size_ptr = aligned as u64;
            }
            return STATUS_SUCCESS;
        }
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    // Windows NT guarantees >= 64KB (AllocationGranularity) alignment for all new reservations,
    // and NtAllocateVirtualMemoryEx can request larger power-of-two alignments (e.g. 128KB/1MB
    // for Windows 11 Segment Heap / Chromium PartitionAlloc).
    let hint = (hint_u64 as usize & !(align - 1)) as *mut c_void;
    let reserve_len = aligned.saturating_add(align);
    let raw = unsafe {
        mmap(
            hint,
            reserve_len,
            map_prot,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if raw == MAP_FAILED {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    let raw_addr = raw as usize;
    let aligned_addr = (raw_addr + (align - 1)) & !(align - 1);
    let lead = aligned_addr - raw_addr;
    if lead > 0 {
        unsafe { munmap(raw, lead) };
    }
    let tail_start = aligned_addr + aligned;
    let tail_len = (raw_addr + reserve_len).saturating_sub(tail_start);
    if tail_len > 0 {
        unsafe { munmap(tail_start as *mut c_void, tail_len) };
    }
    if let Err(st) = new_private(aligned_addr, aligned, protect, op) {
        return st;
    }
    unsafe {
        *base_ptr = aligned_addr as u64;
        *size_ptr = aligned as u64;
    }
    STATUS_SUCCESS
}

pub unsafe fn handle_nt_free_vm(args: &[u64; 11]) -> i32 {
    let base_ptr = args[1] as *mut u64;
    if !current_pseudo_handle(args[0]) {
        return private_vm("NtFreeVirtualMemory", args);
    }
    let _mapping = mapping_guard();
    let size_ptr = args[2] as *mut u64;
    let free_type = args[3] as u32;
    if base_ptr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let base = unsafe { *base_ptr };
    if base == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    // A client can free a buffer that another NT process placed here. It
    // belongs to the kernel's private view table, not the local reservations.
    if free_type == 0x8000 && local_reservation(base as usize).is_none() {
        return private_vm("NtFreeVirtualMemory", args);
    }
    let req_sz = if !size_ptr.is_null() {
        (unsafe { *size_ptr }) as usize
    } else {
        0
    };
    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        eprintln!("[gbexec-vm] FreeVM(base={base:#x}, size={req_sz:#x}, type={free_type:#x})");
    }
    if base >= 0x7fff_ffff_0000 || req_sz as u64 > 0x7fff_ffff_0000 - base {
        return STATUS_INVALID_PARAMETER;
    }
    let page_base = (base as usize) & !4095;
    const MEM_COALESCE_PLACEHOLDERS: u32 = 0x0000_0001;
    const MEM_PRESERVE_PLACEHOLDER: u32 = 0x0000_0002;
    const MEM_DECOMMIT: u32 = 0x4000;
    const MEM_RELEASE: u32 = 0x8000;
    const SYS_MADVISE: i64 = 28;
    const MADV_DONTNEED: i64 = 4;
    if (free_type & (MEM_PRESERVE_PLACEHOLDER | MEM_COALESCE_PLACEHOLDERS)) != 0 {
        // Windows 10/11 placeholder split (MEM_RELEASE | MEM_PRESERVE_PLACEHOLDER) or coalesce
        // (MEM_RELEASE | MEM_COALESCE_PLACEHOLDERS): keep virtual address space reserved as
        // PROT_NONE so subsequent MEM_REPLACE_PLACEHOLDER allocations/mappings succeed cleanly.
        let page_end = ((base as usize) + req_sz + 4095) & !4095;
        let len = page_end.saturating_sub(page_base).max(4096);
        unsafe {
            if mprotect(page_base as *mut c_void, len, 0) != 0
                || syscall(SYS_MADVISE, page_base as i64, len as i64, MADV_DONTNEED) != 0
            {
                return STATUS_UNSUCCESSFUL;
            }
            *base_ptr = page_base as u64;
            if !size_ptr.is_null() {
                *size_ptr = len as u64;
            }
        }
        track_vm_reservation(page_base, len);
        return STATUS_SUCCESS;
    }
    if (free_type & MEM_DECOMMIT) != 0 && (free_type & MEM_RELEASE) == 0 {
        // Keep virtual range reserved (do NOT unmap) so subsequent MEM_COMMIT succeeds,
        // and discard backing pages with MADV_DONTNEED so recommit yields zero-filled memory
        // just like Windows NT.
        let len = if req_sz == 0 {
            local_reservation(page_base)
                .filter(|(s, _)| *s == page_base)
                .map_or(4096, |(_, len)| len)
        } else {
            let page_end = ((base as usize) + req_sz + 4095) & !4095;
            page_end.saturating_sub(page_base).max(4096)
        };
        if let Err(st) = report_private(GB_PRIVATE_MAY_FREE, page_base, len, 0) {
            return st;
        }
        unsafe {
            if mprotect(page_base as *mut c_void, len, 0) != 0
                || syscall(SYS_MADVISE, page_base as i64, len as i64, MADV_DONTNEED) != 0
            {
                return STATUS_UNSUCCESSFUL;
            }
            *base_ptr = page_base as u64;
            if !size_ptr.is_null() {
                *size_ptr = len as u64;
            }
        }
        return update_private(GB_PRIVATE_DECOMMIT, page_base, len, 0);
    } else {
        // On Windows NT, MEM_RELEASE with RegionSize==0 unmaps the entire tracked reservation,
        // while a non-zero RegionSize (used by ntdll Segment Heap / PartitionAlloc to trim a
        // reservation head, tail, or middle) unmaps only the requested byte range and subtracts
        // that interval from any overlapping tracked reservation.
        let len = if req_sz == 0 {
            local_reservation(page_base)
                .filter(|(s, _)| *s == page_base)
                .map_or(4096, |(_, len)| len)
        } else {
            let page_end = ((base as usize) + req_sz + 4095) & !4095;
            page_end.saturating_sub(page_base).max(4096)
        };
        if !local_reservation(page_base).is_some_and(|(start, size)| {
            page_base - start <= size && len <= size - (page_base - start)
        }) {
            return 0xc00000a0u32 as i32; // STATUS_MEMORY_NOT_ALLOCATED
        }
        if let Err(st) = report_private(GB_PRIVATE_MAY_FREE, page_base, len, 0) {
            return st;
        }
        untrack_vm_range(page_base, len);
        unsafe {
            if munmap(page_base as *mut c_void, len) != 0 {
                return STATUS_UNSUCCESSFUL;
            }
            stacks::released(page_base);
            *base_ptr = page_base as u64;
            if !size_ptr.is_null() {
                *size_ptr = len as u64;
            }
        }
    }
    STATUS_SUCCESS
}

/// The kernel changes the protection. Only the record of guard pages lives here, for the fault handler.
pub unsafe fn handle_nt_protect_vm(args: &[u64; 11]) -> i32 {
    let mut call = *args;
    let own = is_current_process_handle(args[0]);
    if own {
        call[0] = u64::MAX;
    }
    let st = kernel_service("NtProtectVirtualMemory")
        .map_or(crate::nt_syscalls::STATUS_NOT_IMPLEMENTED, |id| {
            kernel_service_call(id, &call)
        });
    if own && st == STATUS_SUCCESS {
        let (base, len) = unsafe { (*(args[1] as *const u64), *(args[2] as *const u64)) };
        if let Some(rights) = stacks::guard_rights(base as usize) {
            unsafe { *(args[4] as *mut u32) = rights | PAGE_GUARD };
        }
        stacks::set_guards(base as usize, len as usize, args[3] as u32);
    }
    st
}

pub(crate) fn query_linux_page_win_prot(addr: usize) -> u32 {
    if let Ok(maps) = std::fs::read_to_string("/proc/thread-self/maps") {
        for line in maps.lines() {
            let mut parts = line.split_whitespace();
            let Some(range) = parts.next() else {
                continue;
            };
            let Some(perms) = parts.next() else {
                continue;
            };
            let Some((s_hex, e_hex)) = range.split_once('-') else {
                continue;
            };
            if let (Ok(start), Ok(end)) = (
                usize::from_str_radix(s_hex, 16),
                usize::from_str_radix(e_hex, 16),
            ) && addr >= start
                && addr < end
            {
                let r = perms.contains('r');
                let w = perms.contains('w');
                let x = perms.contains('x');
                return match (r, w, x) {
                    (_, true, true) => 0x40,      // PAGE_EXECUTE_READWRITE
                    (_, false, true) => 0x20,     // PAGE_EXECUTE_READ
                    (_, true, false) => 0x04,     // PAGE_READWRITE
                    (true, false, false) => 0x02, // PAGE_READONLY
                    _ => 0x01,                    // PAGE_NOACCESS
                };
            }
        }
    }
    0x04
}

/// Process-lifetime storage for the initial PEB and loader parameters.
pub fn alloc_bootstrap_bytes(size: usize) -> *mut u8 {
    Box::leak(vec![0u8; size.max(1)].into_boxed_slice()).as_mut_ptr()
}

#[cfg(test)]
mod vm_tests {
    use super::*;

    #[test]
    fn private_reservation_release_preserves_both_sides_and_guard_rights() {
        let mut ranges = VmRanges::from([(0x10000, (0x20000, 0x02)), (0x20000, (0x30000, 0x20))]);
        let mut cuts = vec![];
        cut_ranges(&mut ranges, 0x11000, 0x24000, |lo, hi| cuts.push((lo, hi)));
        assert_eq!(cuts, [(0x20000, 0x24000), (0x11000, 0x20000)]);
        assert_eq!(
            ranges,
            VmRanges::from([(0x10000, (0x11000, 0x02)), (0x24000, (0x30000, 0x20))])
        );
        cut_ranges(&mut ranges, 0x25000, 0x26000, |_, _| {});
        assert_eq!(ranges[&0x24000], (0x25000, 0x20));
        assert_eq!(ranges[&0x26000], (0x30000, 0x20));
        assert_eq!(host_protection(0x102), 0);
        assert_eq!(host_protection(0x02), PROT_READ);
        assert_eq!(host_protection(0x20), PROT_READ | PROT_EXEC);
    }
}
