//! Shared runtime primitives for `gbexec`: SUD selector guard, `/dev/glassbone`
//! NT 10.0 syscall bridge, virtual memory handlers, process heap, and UTF-16 helpers.

use core::cell::{Cell, RefCell};
use core::ffi::c_void;
use core::sync::atomic::{AtomicI32, AtomicU8, AtomicU32, AtomicU64, Ordering};
use glassbone_uapi::{
    GB_DUPLICATE_CLOSE_SOURCE, GB_DUPLICATE_SAME_ACCESS, GB_HANDLE_KIND_KERNEL,
    GB_HANDLE_KIND_NONE, GB_HANDLE_OP_CLOSE, GB_HANDLE_OP_DUPLICATE,
    GB_HANDLE_OP_OPEN_PROCESS_TOKEN, GB_HANDLE_OP_QUERY, GB_HANDLE_OP_RESERVE,
    GB_HANDLE_OP_RESERVE_IN, GB_HANDLE_OP_SET_PROCESS_TOKEN, GB_SERVICE_MAX_ARGS,
    GB_SERVICE_NAME_MAX, GB_W32_STATUS_CALLBACK, GLASSBONE_DEVICE_PATH, GLASSBONE_IOC_BOOT,
    GLASSBONE_IOC_HANDLE, GLASSBONE_IOC_LIST_DRIVERS, GLASSBONE_IOC_NT_SYSCALL,
    GLASSBONE_IOC_SERVICE_CALL, GLASSBONE_IOC_SERVICE_LOOKUP, GLASSBONE_IOC_W32_CALLBACK_RETURN,
    GLASSBONE_IOC_W32_SYSCALL, GLASSBONE_MAX_DRIVERS, GLASSBONE_MAX_WIN_PATH, GbBoot, GbDriverInfo,
    GbHandleOp, GbListDrivers, GbNtSyscall, GbServiceCall, GbServiceLookup, GbW32CallbackReturn,
    GbW32Syscall, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER, STATUS_SUCCESS,
    STATUS_UNSUCCESSFUL, fixed_bytes_to_str, nt_success,
};
use std::collections::HashMap;
use std::sync::Mutex;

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

/// Calling thread's 4-byte-aligned Windows `UniqueThread`.
#[inline]
pub fn current_win_tid() -> u32 {
    const SYS_GETTID_NR: i64 = 186;
    win_cid_from_linux(unsafe { syscall(SYS_GETTID_NR) as u32 })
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
pub static LAST_ERROR: AtomicU32 = AtomicU32::new(0);
pub static WOW64_MODE: AtomicU8 = AtomicU8::new(0);
pub static NTDLL32_WOW64_TRANSITION_VA: AtomicU64 = AtomicU64::new(0);
static NEXT_LDT_ENTRY: AtomicU32 = AtomicU32::new(1);
static LOW32_CURSOR: AtomicU64 = AtomicU64::new(0x1800_0000);

pub static PROCESS_ARGS: Mutex<Vec<String>> = Mutex::new(Vec::new());
pub static MAIN_EXE_PATH: Mutex<String> = Mutex::new(String::new());
pub static ALLOW_STUBS: AtomicU8 = AtomicU8::new(0);

#[derive(Clone)]
pub struct VmReservation {
    pub len: usize,
    pub alloc_prot: u32,
    pub committed: Vec<(usize, usize)>,
}

static HEAP_ALLOCS: Mutex<Option<HashMap<usize, Vec<u8>>>> = Mutex::new(None);
static VM_RESERVATIONS: Mutex<Option<HashMap<usize, VmReservation>>> = Mutex::new(None);
static GUARD_PAGES: Mutex<Option<std::collections::HashSet<usize>>> = Mutex::new(None);
static TLS_SLOTS: Mutex<Option<Vec<bool>>> = Mutex::new(None);

pub fn is_guard_page(page: usize) -> bool {
    let pg = page & !4095;
    GUARD_PAGES
        .lock()
        .ok()
        .and_then(|g| g.as_ref().map(|s| s.contains(&pg)))
        .unwrap_or(false)
}

pub fn register_guard_pages(page_base: usize, len: usize) {
    if let Ok(mut g) = GUARD_PAGES.lock() {
        let set = g.get_or_insert_with(std::collections::HashSet::new);
        let mut p = page_base & !4095;
        let end = p.saturating_add(len);
        while p < end {
            set.insert(p);
            p += 4096;
        }
    }
}

pub fn clear_guard_pages(page_base: usize, len: usize) {
    if let Ok(mut g) = GUARD_PAGES.lock()
        && let Some(set) = g.as_mut()
    {
        let mut p = page_base & !4095;
        let end = p.saturating_add(len);
        while p < end {
            set.remove(&p);
            p += 4096;
        }
    }
}

/// Handle a `PAGE_GUARD` fault (Windows `MmGrowUserStack` semantics): unprotect the faulting
/// page to RW, lower `TEB32.StackLimit` / `TEB64.StackLimit`, and advance the guard page down
/// by one page if inside the thread/fiber's stack reservation. Returns `true` if handled.
pub fn try_handle_guard_page_fault(cr2: u64, is_compat32: bool) -> bool {
    let page = (cr2 as usize) & !4095;
    if page < 0x10000 {
        return false;
    }
    let was_guard = GUARD_PAGES
        .lock()
        .ok()
        .and_then(|mut g| g.as_mut().map(|s| s.remove(&page)))
        .unwrap_or(false);
    if !was_guard {
        return false;
    }
    unsafe {
        mprotect(page as *mut c_void, 4096, PROT_READ | PROT_WRITE);
    }
    // Advance TEB StackLimit and slide the guard page down by 4KB just like ntoskrnl!MmGrowUserStack
    if is_compat32 {
        let teb32 = read_gs_u64(0x00) as usize;
        if teb32 > 0x10000 {
            let sbase = unsafe { *((teb32 + 4) as *const u32) } as usize;
            let slim = unsafe { *((teb32 + 8) as *const u32) } as usize;
            let dealloc = unsafe { *((teb32 + 0xE0C) as *const u32) } as usize;
            if page < slim && page < sbase && (dealloc == 0 || page >= dealloc) {
                unsafe {
                    *((teb32 + 8) as *mut u32) = page as u32;
                }
                let next_guard = page.saturating_sub(4096);
                if dealloc != 0 && next_guard >= dealloc.saturating_add(0x2000) {
                    unsafe {
                        mprotect(next_guard as *mut c_void, 4096, 0);
                    }
                    register_guard_pages(next_guard, 4096);
                }
            }
        }
    } else {
        let teb64 = read_gs_u64(0x30) as usize;
        if teb64 > 0x10000 {
            let sbase = unsafe { *((teb64 + 0x08) as *const u64) } as usize;
            let slim = unsafe { *((teb64 + 0x10) as *const u64) } as usize;
            let dealloc = unsafe { *((teb64 + 0x1478) as *const u64) } as usize;
            if page < slim && page < sbase && (dealloc == 0 || page >= dealloc) {
                unsafe {
                    *((teb64 + 0x10) as *mut u64) = page as u64;
                }
                let next_guard = page.saturating_sub(4096);
                if dealloc != 0 && next_guard >= dealloc.saturating_add(0x2000) {
                    unsafe {
                        mprotect(next_guard as *mut c_void, 4096, 0);
                    }
                    register_guard_pages(next_guard, 4096);
                }
            }
        }
    }
    true
}

type DynLoadFn = fn(&str) -> Option<u64>;
type DynFindFn = fn(&str) -> Option<u64>;
type DynProcFn = fn(u64, &str) -> Option<u64>;
type ThreadSpawnFn = fn(u64, u64, bool) -> Option<(u64, u32)>;

static DYN_LOAD_FN: Mutex<Option<DynLoadFn>> = Mutex::new(None);
static DYN_FIND_FN: Mutex<Option<DynFindFn>> = Mutex::new(None);
static DYN_PROC_FN: Mutex<Option<DynProcFn>> = Mutex::new(None);
static THREAD_SPAWN_FN: Mutex<Option<ThreadSpawnFn>> = Mutex::new(None);

thread_local! {
    static SUD_ACTIVE_ON_THREAD: Cell<bool> = const { Cell::new(false) };
    static THREAD_SUD_PTR: Cell<*const AtomicU8> = const { Cell::new(core::ptr::null()) };
    static TLS_LAST_ERROR: Cell<u32> = const { Cell::new(0) };
    static THREAD_TLS_VALS: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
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

pub fn register_dyn_loader(load_fn: DynLoadFn, find_fn: DynFindFn, proc_fn: DynProcFn) {
    if let Ok(mut g) = DYN_LOAD_FN.lock() {
        *g = Some(load_fn);
    }
    if let Ok(mut g) = DYN_FIND_FN.lock() {
        *g = Some(find_fn);
    }
    if let Ok(mut g) = DYN_PROC_FN.lock() {
        *g = Some(proc_fn);
    }
}

pub fn dyn_find_loaded_module(name: &str) -> Option<u64> {
    let f = (*DYN_FIND_FN.lock().ok()?)?;
    f(name)
}

pub fn register_thread_spawner(spawn_fn: ThreadSpawnFn) {
    if let Ok(mut g) = THREAD_SPAWN_FN.lock() {
        *g = Some(spawn_fn);
    }
}

pub fn spawn_win32_thread(start_addr: u64, param: u64, suspended: bool) -> Option<(u64, u32)> {
    let f = (*THREAD_SPAWN_FN.lock().ok()?)?;
    f(start_addr, param, suspended)
}

pub fn dyn_load_library(name: &str) -> Option<u64> {
    let f = (*DYN_LOAD_FN.lock().ok()?)?;
    f(name)
}

pub fn dyn_get_proc_address(hmod: u64, name: &str) -> Option<u64> {
    let f = (*DYN_PROC_FN.lock().ok()?)?;
    f(hmod, name)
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
    pub fn gethostname(name: *mut u8, len: usize) -> i32;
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
        if cur.checked_add(aligned).is_none_or(|e| e > limit) {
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
pub fn alloc_teb32_ldt(teb32_addr: u32) -> Option<u16> {
    #[repr(C)]
    struct UserDesc {
        entry_number: u32,
        base_addr: u32,
        limit: u32,
        flags: u32,
    }
    let slot = NEXT_LDT_ENTRY.fetch_add(1, Ordering::Relaxed);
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
        }
        if self.2 {
            let sel = read_gs_u64(TEB64_WOW32_FS_SEL_OFF) as u16;
            if sel != 0 {
                write_fs_sel(sel);
            }
        }
    }
}

pub fn set_last_error(code: u32) {
    TLS_LAST_ERROR.with(|c| c.set(code));
    LAST_ERROR.store(code, Ordering::Relaxed);
}

pub fn get_last_error() -> u32 {
    TLS_LAST_ERROR.with(|c| c.get())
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

/// Returns `true` when Microsoft's real Ring-0 `win32k.sys` is loaded in `glassbone.ko`
/// (unless overridden via `GLASSBONE_LEGACY_GUI_BRIDGE=1`). When active, `gbexec` runs
/// unmodified Windows `user32.dll`, `gdi32.dll`, `gdi32full.dll`, `msimg32.dll`, and
/// `win32u.dll` directly against `glassbone.ko` instead of legacy userspace GUI bridges.
pub fn kernel_win32k_active() -> bool {
    static ACTIVE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ACTIVE.get_or_init(|| {
        if let Ok(v) = std::env::var("GLASSBONE_LEGACY_GUI_BRIDGE")
            && matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
        {
            return false;
        }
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
    };
    let rc = unsafe { ioctl(fd, GLASSBONE_IOC_W32_SYSCALL, &mut req) };
    if rc != 0 {
        return None;
    }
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
    };
    let rc = unsafe { ioctl(fd, GLASSBONE_IOC_W32_CALLBACK_RETURN, &mut req) };
    if rc != 0 {
        return None;
    }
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
    let mut op = GbHandleOp {
        op: GB_HANDLE_OP_CLOSE,
        handle: h,
        ..Default::default()
    };
    kernel_handle_op(&mut op).map(|()| op.kind)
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

/// What NtDuplicateObject duplicates and where to.
pub struct KernelDuplicate {
    /// Process of `handle` (0: this process).
    pub source_pid: u32,
    pub handle: u64,
    /// Process that receives the new handle (0: this process).
    pub target_pid: u32,
    pub access: u32,
    pub inherit: bool,
    /// NtDuplicateObject's options (DUPLICATE_CLOSE_SOURCE, DUPLICATE_SAME_ACCESS).
    pub options: u32,
}

/// NtDuplicateObject of a kernel object through the kernel's object manager. `None` when
/// the source handle is not a kernel object's (an object gbexec implements, or no entry),
/// otherwise the new handle or the NTSTATUS.
pub fn kernel_duplicate_handle(d: &KernelDuplicate) -> Option<Result<u64, i32>> {
    let fd = GB_FD.load(Ordering::Acquire);
    if fd < 0 {
        return None;
    }
    let mut op = GbHandleOp {
        op: GB_HANDLE_OP_DUPLICATE,
        handle: d.handle,
        source_pid: d.source_pid,
        target_pid: d.target_pid,
        access: d.access,
        attributes: if d.inherit { OBJ_INHERIT } else { 0 },
        options: d.options & (GB_DUPLICATE_CLOSE_SOURCE | GB_DUPLICATE_SAME_ACCESS),
        ..Default::default()
    };
    let rc = unsafe { ioctl(fd, GLASSBONE_IOC_HANDLE, &mut op) };
    if rc != 0 || op.kind != GB_HANDLE_KIND_KERNEL {
        return None;
    }
    Some(if nt_success(op.nt_status) {
        Ok(op.handle)
    } else {
        Err(op.nt_status)
    })
}

/// Opens the primary Token of process `pid` (0: this process) in the kernel's object manager.
pub fn kernel_open_process_token(pid: u32, access: u32, inherit: bool) -> Result<u64, i32> {
    let fd = GB_FD.load(Ordering::Acquire);
    if fd < 0 {
        return Err(STATUS_UNSUCCESSFUL);
    }
    let mut op = GbHandleOp {
        op: GB_HANDLE_OP_OPEN_PROCESS_TOKEN,
        source_pid: pid,
        access,
        attributes: if inherit { OBJ_INHERIT } else { 0 },
        ..Default::default()
    };
    let rc = unsafe { ioctl(fd, GLASSBONE_IOC_HANDLE, &mut op) };
    if rc != 0 {
        return Err(STATUS_UNSUCCESSFUL);
    }
    if nt_success(op.nt_status) {
        Ok(op.handle)
    } else {
        Err(op.nt_status)
    }
}

/// Replaces the primary Token of process `pid` (0: this process) from a caller kernel Token handle.
pub fn kernel_set_process_token(pid: u32, token_handle: u64) -> i32 {
    let fd = GB_FD.load(Ordering::Acquire);
    if fd < 0 {
        return STATUS_UNSUCCESSFUL;
    }
    let mut op = GbHandleOp {
        op: GB_HANDLE_OP_SET_PROCESS_TOKEN,
        target_pid: pid,
        handle: token_handle,
        ..Default::default()
    };
    let rc = unsafe { ioctl(fd, GLASSBONE_IOC_HANDLE, &mut op) };
    if rc != 0 {
        STATUS_UNSUCCESSFUL
    } else {
        op.nt_status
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
    let fd = GB_FD.load(Ordering::Acquire);
    let mut req = GbServiceCall {
        service: id,
        ..Default::default()
    };
    let n = args.len().min(GB_SERVICE_MAX_ARGS);
    req.args[..n].copy_from_slice(&args[..n]);
    let rc = unsafe { ioctl(fd, GLASSBONE_IOC_SERVICE_CALL, &mut req) };
    if rc < 0 {
        STATUS_UNSUCCESSFUL
    } else {
        req.nt_status
    }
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
    if rc != 0 || req.nt_status != STATUS_OBJECT_NAME_COLLISION {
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

fn add_committed_range(ranges: &mut Vec<(usize, usize)>, start: usize, end: usize) {
    if start >= end {
        return;
    }
    ranges.push((start, end));
    ranges.sort_unstable_by_key(|&(s, _)| s);
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(ranges.len());
    for (s, e) in ranges.drain(..) {
        if let Some(last) = merged.last_mut()
            && s <= last.1
        {
            if e > last.1 {
                last.1 = e;
            }
        } else {
            merged.push((s, e));
        }
    }
    *ranges = merged;
}

fn remove_committed_range(ranges: &mut Vec<(usize, usize)>, start: usize, end: usize) {
    if start >= end || ranges.is_empty() {
        return;
    }
    let mut next: Vec<(usize, usize)> = Vec::with_capacity(ranges.len() + 1);
    for (s, e) in ranges.drain(..) {
        if e <= start || s >= end {
            next.push((s, e));
        } else {
            if s < start {
                next.push((s, start));
            }
            if e > end {
                next.push((end, e));
            }
        }
    }
    *ranges = next;
}

fn clamp_committed_ranges(ranges: &[(usize, usize)], lo: usize, hi: usize) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    for &(s, e) in ranges {
        let cs = s.max(lo);
        let ce = e.min(hi);
        if cs < ce {
            out.push((cs, ce));
        }
    }
    out
}

pub fn untrack_vm_range(base: usize, len: usize) {
    let end = base.saturating_add(len);
    if len == 0 {
        return;
    }
    if let Ok(mut g) = VM_RESERVATIONS.lock()
        && let Some(m) = g.as_mut()
    {
        let overlapping: Vec<(usize, VmReservation)> = m
            .iter()
            .filter_map(|(&s, r)| {
                let e = s.saturating_add(r.len);
                if s < end && e > base {
                    Some((s, r.clone()))
                } else {
                    None
                }
            })
            .collect();
        for (s, r) in overlapping {
            m.remove(&s);
            let e = s.saturating_add(r.len);
            if s < base {
                m.insert(
                    s,
                    VmReservation {
                        len: base - s,
                        alloc_prot: r.alloc_prot,
                        committed: clamp_committed_ranges(&r.committed, s, base),
                    },
                );
            }
            if e > end {
                m.insert(
                    end,
                    VmReservation {
                        len: e - end,
                        alloc_prot: r.alloc_prot,
                        committed: clamp_committed_ranges(&r.committed, end, e),
                    },
                );
            }
        }
    }
}

pub fn track_vm_reservation_full(
    base: usize,
    len: usize,
    alloc_prot: u32,
    initially_committed: bool,
) {
    if len == 0 {
        return;
    }
    untrack_vm_range(base, len);
    let committed = if initially_committed {
        vec![(base, base.saturating_add(len))]
    } else {
        Vec::new()
    };
    if let Ok(mut g) = VM_RESERVATIONS.lock() {
        g.get_or_insert_with(HashMap::new).insert(
            base,
            VmReservation {
                len,
                alloc_prot: alloc_prot & 0xFF,
                committed,
            },
        );
    }
}

pub fn track_vm_reservation(base: usize, len: usize) {
    track_vm_reservation_full(base, len, 0x04, false);
}

fn mark_vm_committed(base: usize, len: usize) {
    let end = base.saturating_add(len);
    if len == 0 {
        return;
    }
    if let Ok(mut g) = VM_RESERVATIONS.lock()
        && let Some(m) = g.as_mut()
    {
        for (&s, r) in m.iter_mut() {
            let e = s.saturating_add(r.len);
            if s < end && e > base {
                add_committed_range(&mut r.committed, base.max(s), end.min(e));
            }
        }
    }
}

fn mark_vm_decommitted(base: usize, len: usize) {
    let end = base.saturating_add(len);
    if len == 0 {
        return;
    }
    if let Ok(mut g) = VM_RESERVATIONS.lock()
        && let Some(m) = g.as_mut()
    {
        for (&s, r) in m.iter_mut() {
            let e = s.saturating_add(r.len);
            if s < end && e > base {
                remove_committed_range(&mut r.committed, base.max(s), end.min(e));
            }
        }
    }
}

/// Look up tracked Windows `NtAllocateVirtualMemory` reservation containing `addr`.
/// Returns `(alloc_base, alloc_len, alloc_prot, is_committed_at_addr, state_run_end)`.
pub fn lookup_vm_reservation(addr: usize) -> Option<(usize, usize, u32, bool, usize)> {
    let g = VM_RESERVATIONS.lock().ok()?;
    let m = g.as_ref()?;
    for (&s, r) in m.iter() {
        let e = s.saturating_add(r.len);
        if addr >= s && addr < e {
            for &(cs, ce) in &r.committed {
                if addr >= cs && addr < ce {
                    return Some((s, r.len, r.alloc_prot, true, ce.min(e)));
                }
                if cs > addr {
                    return Some((s, r.len, r.alloc_prot, false, cs.min(e)));
                }
            }
            return Some((s, r.len, r.alloc_prot, false, e));
        }
    }
    None
}

/// Find and reserve an aligned free region `[cand, cand + len)` strictly inside `[lo, hi]`
/// by scanning `/proc/self/maps` gaps and mapping with `MAP_FIXED_NOREPLACE`.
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
    let maps = std::fs::read_to_string("/proc/self/maps").ok()?;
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

/// NtAllocateVirtualMemory in another process: pages from its remote-VM arena, at an
/// address the kernel picks (a requested base cannot be honored across processes).
unsafe fn remote_alloc_vm(args: &[u64; 11]) -> i32 {
    const STATUS_CONFLICTING_ADDRESSES: i32 = 0xC000_0018u32 as i32;
    const STATUS_INVALID_HANDLE: i32 = 0xC000_0008u32 as i32;
    let base_ptr = args[1] as *mut u64;
    let size_ptr = args[3] as *mut u64;
    if base_ptr.is_null() || size_ptr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let Some(pid) = crate::nt_syscalls::process_handle_pid(args[0]) else {
        return STATUS_INVALID_HANDLE;
    };
    if unsafe { *base_ptr } != 0 {
        return STATUS_CONFLICTING_ADDRESSES;
    }
    match crate::remote_vm::alloc(pid, unsafe { *size_ptr } as usize) {
        Ok((addr, size)) => {
            unsafe {
                *base_ptr = addr;
                *size_ptr = size as u64;
            }
            STATUS_SUCCESS
        }
        Err(st) => st,
    }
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
    if !is_current_process_handle(args[0]) {
        return unsafe { remote_alloc_vm(args) };
    }
    let base_ptr = args[1] as *mut u64;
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
    if req_size == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let aligned = (req_size + 4095) & !4095;
    let is_guard = (protect & 0x100) != 0;
    let prot = if is_guard {
        0
    } else {
        match protect & 0xFF {
            0x01 => 0, // PAGE_NOACCESS -> PROT_NONE
            0x02 => PROT_READ,
            0x10 => PROT_EXEC,
            0x20 => PROT_READ | PROT_EXEC,
            0x40 | 0x80 => PROT_READ | PROT_WRITE | PROT_EXEC,
            _ => PROT_READ | PROT_WRITE,
        }
    };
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
            let m = unsafe {
                mmap(
                    page_base as *mut c_void,
                    len,
                    prot,
                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED,
                    -1,
                    0,
                )
            };
            if m == MAP_FAILED {
                return STATUS_INSUFFICIENT_RESOURCES;
            }
        }
        mark_vm_committed(page_base, len);
        if is_guard {
            register_guard_pages(page_base, len);
        } else {
            clear_guard_pages(page_base, len);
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
        track_vm_reservation_full(req_base, map_len, protect, is_committed);
        if is_committed && is_guard {
            register_guard_pages(req_base, map_len);
        } else {
            clear_guard_pages(req_base, map_len);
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
        track_vm_reservation_full(addr, aligned, protect, is_committed);
        if is_committed && is_guard {
            register_guard_pages(addr, aligned);
        }
        unsafe {
            *base_ptr = addr as u64;
            *size_ptr = aligned as u64;
        }
        return STATUS_SUCCESS;
    }

    // When ZeroBits != 0 (e.g. WoW64 32-bit allocations with ZeroBits = 0x7FFFFFFF or 32..34),
    // respect the upper address limit so 32-bit / truncated pointers never overflow.
    let zero_bits = args[2];
    if hint_u64 == 0 && zero_bits != 0 {
        let max_limit: usize = if zero_bits >= 0x1_0000 {
            (zero_bits as usize).min(0x7FFF_FFFE_FFFF)
        } else if zero_bits < 48 {
            ((1u64 << (64 - zero_bits)) - 1) as usize
        } else {
            0x7E00_0000
        };
        if max_limit <= 0x8000_0000 {
            let Some(low) = alloc_low32_pages(aligned, 0, map_prot) else {
                return STATUS_INSUFFICIENT_RESOURCES;
            };
            let low_aligned = ((aligned) + 0xFFFF) & !0xFFFF;
            track_vm_reservation_full(low as usize, low_aligned, protect, is_committed);
            if is_committed && is_guard {
                register_guard_pages(low as usize, aligned);
            }
            unsafe {
                *base_ptr = low as u64;
                *size_ptr = aligned as u64;
            }
            return STATUS_SUCCESS;
        }
        if let Some(addr) = alloc_vm_in_range(0x10000, max_limit, aligned, align, map_prot) {
            track_vm_reservation_full(addr, aligned, protect, is_committed);
            if is_committed && is_guard {
                register_guard_pages(addr, aligned);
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
    track_vm_reservation_full(aligned_addr, aligned, protect, is_committed);
    if is_committed && is_guard {
        register_guard_pages(aligned_addr, aligned);
    }
    unsafe {
        *base_ptr = aligned_addr as u64;
        *size_ptr = aligned as u64;
    }
    STATUS_SUCCESS
}

/// Reserve a 64KB-aligned user thread/fiber stack for `NtSetInformationProcess(ProcessThreadStackAllocation)`.
/// Maps the full reservation RW (Linux demand-zero anonymous pages) so both Windows `__chkstk` and
/// bridged Linux libraries (e.g. Vulkan/Mesa ICDs) can safely grow the stack without guard-page traps.
pub fn reserve_user_stack(reserve_size: usize) -> Option<u64> {
    let aligned = ((reserve_size.max(0x10000)) + 0xFFFF) & !0xFFFF;
    if WOW64_MODE.load(Ordering::Relaxed) != 0 {
        let low = alloc_low32_pages(aligned, 0, PROT_READ | PROT_WRITE)?;
        track_vm_reservation_full(low as usize, aligned, 0x04, true);
        return Some(low as u64);
    }
    let align = 0x10000usize;
    let total = aligned.checked_add(align)?;
    let raw = unsafe {
        mmap(
            core::ptr::null_mut(),
            total,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if raw == MAP_FAILED {
        return None;
    }
    let raw_addr = raw as usize;
    let aligned_addr = (raw_addr + (align - 1)) & !(align - 1);
    let lead = aligned_addr - raw_addr;
    if lead > 0 {
        unsafe { munmap(raw, lead) };
    }
    let tail_start = aligned_addr + aligned;
    let tail_len = (raw_addr + total).saturating_sub(tail_start);
    if tail_len > 0 {
        unsafe { munmap(tail_start as *mut c_void, tail_len) };
    }
    track_vm_reservation_full(aligned_addr, aligned, 0x04, true);
    Some(aligned_addr as u64)
}

pub unsafe fn handle_nt_free_vm(args: &[u64; 11]) -> i32 {
    const MEM_RELEASE_TYPE: u32 = 0x8000;
    let base_ptr = args[1] as *mut u64;
    if !is_current_process_handle(args[0]) {
        // Another process's memory: only arena runs another process gave it can be
        // released from here.
        let Some(pid) = crate::nt_syscalls::process_handle_pid(args[0]) else {
            return STATUS_SUCCESS;
        };
        if base_ptr.is_null() || args[3] as u32 & MEM_RELEASE_TYPE == 0 {
            return STATUS_INVALID_PARAMETER;
        }
        return crate::remote_vm::free(pid, unsafe { *base_ptr });
    }
    let size_ptr = args[2] as *mut u64;
    let free_type = args[3] as u32;
    if base_ptr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let base = unsafe { *base_ptr };
    if base == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    if crate::remote_vm::in_own_arena(base) {
        // A buffer another process (LSA) allocated here: back to the arena.
        // Decommitting keeps the run (its pages stay mapped and zero-cost until touched).
        return if free_type & MEM_RELEASE_TYPE == 0 || crate::remote_vm::free_own(base) {
            STATUS_SUCCESS
        } else {
            crate::remote_vm::STATUS_MEMORY_NOT_ALLOCATED
        };
    }
    let req_sz = if !size_ptr.is_null() {
        (unsafe { *size_ptr }) as usize
    } else {
        0
    };
    if TRACE_SYSCALLS.load(Ordering::Relaxed) != 0 {
        eprintln!("[gbexec-vm] FreeVM(base={base:#x}, size={req_sz:#x}, type={free_type:#x})");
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
            syscall(SYS_MADVISE, page_base as i64, len as i64, MADV_DONTNEED);
            mprotect(page_base as *mut c_void, len, 0);
            *base_ptr = page_base as u64;
            if !size_ptr.is_null() {
                *size_ptr = len as u64;
            }
        }
        track_vm_reservation(page_base, len);
        clear_guard_pages(page_base, len);
        return STATUS_SUCCESS;
    }
    if (free_type & MEM_DECOMMIT) != 0 && (free_type & MEM_RELEASE) == 0 {
        // Keep virtual range reserved (do NOT unmap) so subsequent MEM_COMMIT succeeds,
        // and discard backing pages with MADV_DONTNEED so recommit yields zero-filled memory
        // just like Windows NT.
        let len = if req_sz == 0 {
            let tracked = VM_RESERVATIONS
                .lock()
                .ok()
                .and_then(|g| g.as_ref().and_then(|m| m.get(&page_base).map(|r| r.len)))
                .unwrap_or(4096);
            (tracked.max(4096) + 4095) & !4095
        } else {
            let page_end = ((base as usize) + req_sz + 4095) & !4095;
            page_end.saturating_sub(page_base).max(4096)
        };
        unsafe {
            syscall(SYS_MADVISE, page_base as i64, len as i64, MADV_DONTNEED);
            mprotect(page_base as *mut c_void, len, 0);
            *base_ptr = page_base as u64;
            if !size_ptr.is_null() {
                *size_ptr = len as u64;
            }
        }
        mark_vm_decommitted(page_base, len);
        clear_guard_pages(page_base, len);
    } else {
        // On Windows NT, MEM_RELEASE with RegionSize==0 unmaps the entire tracked reservation,
        // while a non-zero RegionSize (used by ntdll Segment Heap / PartitionAlloc to trim a
        // reservation head, tail, or middle) unmaps only the requested byte range and subtracts
        // that interval from any overlapping tracked reservation.
        let len = if req_sz == 0 {
            let tracked = VM_RESERVATIONS
                .lock()
                .ok()
                .and_then(|mut g| g.as_mut().and_then(|m| m.remove(&page_base).map(|r| r.len)))
                .unwrap_or(4096);
            (tracked.max(4096) + 4095) & !4095
        } else {
            let page_end = ((base as usize) + req_sz + 4095) & !4095;
            let req_len = page_end.saturating_sub(page_base).max(4096);
            untrack_vm_range(page_base, req_len);
            req_len
        };
        unsafe {
            munmap(page_base as *mut c_void, len);
            *base_ptr = page_base as u64;
            if !size_ptr.is_null() {
                *size_ptr = len as u64;
            }
        }
        clear_guard_pages(page_base, len);
    }
    STATUS_SUCCESS
}

pub unsafe fn handle_nt_protect_vm(args: &[u64; 11]) -> i32 {
    if !is_current_process_handle(args[0]) {
        return STATUS_SUCCESS;
    }
    let base_ptr = args[1] as *mut u64;
    let size_ptr = args[2] as *mut u64;
    let new_prot = args[3] as u32;
    let old_prot = args[4] as *mut u32;
    if base_ptr.is_null() || size_ptr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let is_guard = (new_prot & 0x100) != 0;
    let prot = if is_guard {
        0
    } else {
        match new_prot & 0xFF {
            0x01 => 0,
            0x02 => PROT_READ,
            0x04 | 0x08 => PROT_READ | PROT_WRITE,
            0x10 => PROT_EXEC,
            0x20 => PROT_READ | PROT_EXEC,
            0x40 | 0x80 => PROT_READ | PROT_WRITE | PROT_EXEC,
            _ => PROT_READ | PROT_WRITE,
        }
    };
    let raw_base = unsafe { *base_ptr } as usize;
    let raw_size = (unsafe { *size_ptr } as usize).max(1);
    let page_base = raw_base & !4095;
    let page_end = (raw_base + raw_size + 4095) & !4095;
    let len = page_end.saturating_sub(page_base).max(4096);
    let prev_win_prot = if !old_prot.is_null() {
        query_linux_page_win_prot(page_base)
    } else {
        0x04
    };
    if unsafe { mprotect(page_base as *mut c_void, len, prot) } != 0 {
        return STATUS_UNSUCCESSFUL;
    }
    if is_guard {
        register_guard_pages(page_base, len);
    } else {
        clear_guard_pages(page_base, len);
    }
    unsafe {
        *base_ptr = page_base as u64;
        *size_ptr = len as u64;
        if !old_prot.is_null() {
            *old_prot = prev_win_prot;
        }
    }
    STATUS_SUCCESS
}

fn query_linux_page_win_prot(addr: usize) -> u32 {
    if let Ok(maps) = std::fs::read_to_string("/proc/self/maps") {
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

pub fn heap_alloc(size: usize, zero: bool) -> *mut c_void {
    let alloc_len = size.max(1);
    let mut buf = vec![0u8; alloc_len];
    if !zero {
        // Vec is already zeroed cleanly; keeping deterministic zeroing avoids UB.
    }
    let ptr = buf.as_mut_ptr() as usize;
    if let Ok(mut guard) = HEAP_ALLOCS.lock() {
        guard.get_or_insert_with(HashMap::new).insert(ptr, buf);
        ptr as *mut c_void
    } else {
        core::ptr::null_mut()
    }
}

pub fn heap_free(ptr: *mut c_void) -> bool {
    if ptr.is_null() {
        return true;
    }
    if let Ok(mut guard) = HEAP_ALLOCS.lock()
        && let Some(map) = guard.as_mut()
    {
        return map.remove(&(ptr as usize)).is_some();
    }
    false
}

pub fn heap_realloc(ptr: *mut c_void, new_size: usize) -> *mut c_void {
    if ptr.is_null() {
        return heap_alloc(new_size, true);
    }
    let alloc_len = new_size.max(1);
    if let Ok(mut guard) = HEAP_ALLOCS.lock()
        && let Some(map) = guard.as_mut()
        && let Some(old) = map.remove(&(ptr as usize))
    {
        let mut next = vec![0u8; alloc_len];
        let copy_n = old.len().min(alloc_len);
        next[..copy_n].copy_from_slice(&old[..copy_n]);
        let new_ptr = next.as_mut_ptr() as usize;
        map.insert(new_ptr, next);
        return new_ptr as *mut c_void;
    }
    heap_alloc(alloc_len, true)
}

pub fn heap_size(ptr: *mut c_void) -> usize {
    if ptr.is_null() {
        return 0;
    }
    if let Ok(guard) = HEAP_ALLOCS.lock()
        && let Some(map) = guard.as_ref()
        && let Some(buf) = map.get(&(ptr as usize))
    {
        return buf.len();
    }
    0
}

pub fn tls_alloc() -> u32 {
    if let Ok(mut guard) = TLS_SLOTS.lock() {
        let slots = guard.get_or_insert_with(Vec::new);
        for (i, used) in slots.iter_mut().enumerate() {
            if !*used {
                *used = true;
                THREAD_TLS_VALS.with(|v| {
                    let mut b = v.borrow_mut();
                    if i < b.len() {
                        b[i] = 0;
                    }
                });
                return i as u32;
            }
        }
        if slots.len() < 1088 {
            let idx = slots.len() as u32;
            slots.push(true);
            return idx;
        }
    }
    u32::MAX
}

pub fn tls_get(idx: u32) -> u64 {
    let i = idx as usize;
    THREAD_TLS_VALS.with(|v| v.borrow().get(i).copied().unwrap_or(0))
}

pub fn tls_set(idx: u32, val: u64) -> bool {
    let i = idx as usize;
    if i >= 1088 {
        return false;
    }
    THREAD_TLS_VALS.with(|v| {
        let mut b = v.borrow_mut();
        if b.len() <= i {
            b.resize(i + 1, 0);
        }
        b[i] = val;
    });
    true
}

pub fn tls_free(idx: u32) -> bool {
    let i = idx as usize;
    if let Ok(mut guard) = TLS_SLOTS.lock()
        && let Some(slots) = guard.as_mut()
        && let Some(used) = slots.get_mut(i)
    {
        *used = false;
        return true;
    }
    false
}

pub unsafe fn read_ansi_cstr(ptr: *const u8, max_bytes: usize) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while len < max_bytes && unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    let slice = unsafe { core::slice::from_raw_parts(ptr, len) };
    String::from_utf8_lossy(slice).into_owned()
}

pub unsafe fn write_ansi_cstr(dst: *mut u8, cap: usize, s: &str) -> usize {
    if dst.is_null() || cap == 0 {
        return 0;
    }
    let bytes = s.as_bytes();
    let n = bytes.len().min(cap - 1);
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), dst, n);
        *dst.add(n) = 0;
    }
    n
}

pub unsafe fn read_wide_cstr(ptr: *const u16, max_chars: usize) -> String {
    if ptr.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while len < max_chars && unsafe { *ptr.add(len) } != 0 {
        len += 1;
    }
    let slice = unsafe { core::slice::from_raw_parts(ptr, len) };
    String::from_utf16_lossy(slice)
}

pub unsafe fn write_wide_cstr(dst: *mut u16, cap: usize, s: &str) -> usize {
    if dst.is_null() || cap == 0 {
        return 0;
    }
    let mut n = 0usize;
    for unit in s.encode_utf16() {
        if n + 1 >= cap {
            break;
        }
        unsafe { *dst.add(n) = unit };
        n += 1;
    }
    unsafe { *dst.add(n) = 0 };
    n
}

/* ---------------- Generic Linux Host Hardware Probing ---------------- */

#[derive(Debug, Clone)]
pub struct HostGpuInfo {
    pub vendor_id: u32,
    pub device_id: u32,
    pub subsys_vendor_id: u32,
    pub subsys_device_id: u32,
    pub revision_id: u32,
    pub vram_bytes: u64,
    pub shared_bytes: u64,
    pub description: String,
    pub chip_type: String,
    pub pnp_device_path: String,
}

fn parse_sysfs_hex(path: &std::path::Path) -> Option<u32> {
    let s = std::fs::read_to_string(path).ok()?;
    let trimmed = s.trim();
    let hex = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    u32::from_str_radix(hex, 16).ok()
}

pub fn host_cpu_count() -> u32 {
    static NCPU: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *NCPU.get_or_init(|| {
        std::thread::available_parallelism()
            .map(|n| (n.get() as u32).clamp(1, 64))
            .unwrap_or(4)
    })
}

pub fn host_cpu_affinity_mask() -> u64 {
    let n = host_cpu_count();
    if n >= 64 {
        u64::MAX
    } else {
        1u64.wrapping_shl(n) - 1
    }
}

#[derive(Clone, Copy, Debug)]
pub struct HostMemInfo {
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub committed_bytes: u64,
    pub shared_bytes: u64,
    pub commit_limit_bytes: u64,
}

pub fn host_mem_info() -> HostMemInfo {
    let mut total_kb = 0u64;
    let mut avail_kb = 0u64;
    let mut free_kb = 0u64;
    let mut committed_kb = 0u64;
    let mut commit_limit_kb = 0u64;
    let mut shmem_kb = 0u64;
    if let Ok(text) = std::fs::read_to_string("/proc/meminfo") {
        for line in text.lines() {
            let parse_kb = |prefix: &str| -> Option<u64> {
                line.strip_prefix(prefix)?
                    .split_whitespace()
                    .next()?
                    .parse::<u64>()
                    .ok()
            };
            if let Some(v) = parse_kb("MemTotal:") {
                total_kb = v;
            } else if let Some(v) = parse_kb("MemAvailable:") {
                avail_kb = v;
            } else if let Some(v) = parse_kb("MemFree:") {
                free_kb = v;
            } else if let Some(v) = parse_kb("Committed_AS:") {
                committed_kb = v;
            } else if let Some(v) = parse_kb("CommitLimit:") {
                commit_limit_kb = v;
            } else if let Some(v) = parse_kb("Shmem:") {
                shmem_kb = v;
            }
        }
    }
    let total_bytes = if total_kb > 0 {
        total_kb.saturating_mul(1024)
    } else {
        4u64 * 1024 * 1024 * 1024
    };
    let available_bytes = if avail_kb > 0 {
        avail_kb.saturating_mul(1024).min(total_bytes)
    } else if free_kb > 0 {
        free_kb.saturating_mul(1024).min(total_bytes)
    } else {
        total_bytes / 2
    };
    let committed_bytes = if committed_kb > 0 {
        committed_kb.saturating_mul(1024)
    } else {
        total_bytes.saturating_sub(available_bytes)
    };
    let commit_limit_bytes = if commit_limit_kb > 0 {
        commit_limit_kb.saturating_mul(1024).max(total_bytes)
    } else {
        total_bytes.saturating_add(total_bytes / 2)
    };
    HostMemInfo {
        total_bytes,
        available_bytes,
        committed_bytes,
        shared_bytes: shmem_kb.saturating_mul(1024),
        commit_limit_bytes,
    }
}

pub fn host_total_ram_bytes() -> u64 {
    static RAM: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *RAM.get_or_init(|| host_mem_info().total_bytes)
}

pub fn host_total_pages() -> u32 {
    (host_total_ram_bytes() / 4096).min(u32::MAX as u64) as u32
}

pub fn host_display_modes() -> &'static [(u32, u32)] {
    static MODES: std::sync::OnceLock<Vec<(u32, u32)>> = std::sync::OnceLock::new();
    MODES.get_or_init(|| {
        let mut out: Vec<(u32, u32)> = Vec::new();
        if let Ok(entries) = std::fs::read_dir("/sys/class/drm") {
            let mut connectors: Vec<std::path::PathBuf> =
                entries.flatten().map(|e| e.path()).collect();
            connectors.sort();
            for p in connectors {
                let status = std::fs::read_to_string(p.join("status")).unwrap_or_default();
                if status.trim() != "connected" {
                    continue;
                }
                if let Ok(modes) = std::fs::read_to_string(p.join("modes")) {
                    for line in modes.lines() {
                        if let Some((ws, hs)) = line.trim().split_once('x')
                            && let (Ok(w), Ok(h)) = (ws.parse::<u32>(), hs.parse::<u32>())
                            && w >= 640
                            && h >= 480
                            && !out.contains(&(w, h))
                        {
                            out.push((w, h));
                        }
                    }
                    if !out.is_empty() {
                        break;
                    }
                }
            }
        }
        if out.is_empty() {
            out.extend_from_slice(&[
                (1920, 1080),
                (1600, 900),
                (1280, 720),
                (1024, 768),
                (800, 600),
            ]);
        }
        out
    })
}

pub fn host_display_size() -> (u32, u32) {
    host_display_modes()[0]
}

static GPU_RENDERER_OVERRIDE: Mutex<Option<String>> = Mutex::new(None);

pub fn set_host_gpu_renderer(renderer: &str) {
    let clean = renderer.trim();
    if clean.is_empty() {
        return;
    }
    if let Ok(mut g) = GPU_RENDERER_OVERRIDE.lock() {
        *g = Some(clean.to_string());
    }
}

pub fn host_gpu_info() -> HostGpuInfo {
    static BASE: std::sync::OnceLock<HostGpuInfo> = std::sync::OnceLock::new();
    let mut info = BASE
        .get_or_init(|| {
            let mut vendor_id = 0x1AF4u32;
            let mut device_id = 0x1050u32;
            let mut subsys_vendor_id = 0u32;
            let mut subsys_device_id = 0u32;
            let mut revision_id = 0u32;
            let mut driver_name = String::new();
            let mut vram_bytes = 0u64;

            if let Ok(entries) = std::fs::read_dir("/sys/class/drm") {
                let mut cards: Vec<std::path::PathBuf> = entries
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| {
                        p.file_name()
                            .and_then(|n| n.to_str())
                            .map(|s| s.starts_with("card") && !s.contains('-'))
                            .unwrap_or(false)
                    })
                    .collect();
                cards.sort();
                for card in cards {
                    let dev = card.join("device");
                    let Some(vid) = parse_sysfs_hex(&dev.join("vendor")) else {
                        continue;
                    };
                    let Some(did) = parse_sysfs_hex(&dev.join("device")) else {
                        continue;
                    };
                    vendor_id = vid;
                    device_id = did;
                    subsys_vendor_id =
                        parse_sysfs_hex(&dev.join("subsystem_vendor")).unwrap_or(vid);
                    subsys_device_id =
                        parse_sysfs_hex(&dev.join("subsystem_device")).unwrap_or(did);
                    revision_id = parse_sysfs_hex(&dev.join("revision")).unwrap_or(0);
                    if let Ok(s) = std::fs::read_to_string(dev.join("mem_info_vram_total"))
                        && let Ok(v) = s.trim().parse::<u64>()
                        && v > 0
                    {
                        vram_bytes = v;
                    }
                    if let Ok(uev) = std::fs::read_to_string(dev.join("uevent")) {
                        for line in uev.lines() {
                            if let Some(d) = line.strip_prefix("DRIVER=") {
                                driver_name = d.trim().to_string();
                            }
                        }
                    }
                    break;
                }
            }

            let total_ram = host_total_ram_bytes();
            let shared_bytes = (total_ram / 2).max(1024 * 1024 * 1024);
            if vram_bytes == 0 {
                // Virtual/UMA adapters without dedicated VRAM sysfs node share host RAM budget.
                vram_bytes = (total_ram / 4).clamp(1024 * 1024 * 1024, 4 * 1024 * 1024 * 1024);
            }
            let vendor_label = match vendor_id {
                0x1002 => "AMD",
                0x10DE => "NVIDIA",
                0x8086 => "Intel",
                0x1AF4 => "VirtIO",
                _ => "Linux DRM",
            };
            let chip_type = if driver_name.is_empty() {
                format!("{vendor_label} GPU ({vendor_id:04X}:{device_id:04X})")
            } else {
                format!("{vendor_label} {driver_name} ({vendor_id:04X}:{device_id:04X})")
            };
            let description = format!("{chip_type} (Glassbone WDDM)");
            let subsys_combined =
                (subsys_device_id & 0xFFFF).wrapping_shl(16) | (subsys_vendor_id & 0xFFFF);
            let pnp_device_path = format!(
                "\\\\?\\PCI#VEN_{vendor_id:04X}&DEV_{device_id:04X}&SUBSYS_{subsys_combined:08X}&REV_{revision_id:02X}#3&00000000&0&00#{{1ca05180-a699-450a-9a0c-de4fbe3ddd89}}"
            );
            HostGpuInfo {
                vendor_id,
                device_id,
                subsys_vendor_id,
                subsys_device_id,
                revision_id,
                vram_bytes,
                shared_bytes,
                description,
                chip_type,
                pnp_device_path,
            }
        })
        .clone();

    if let Ok(g) = GPU_RENDERER_OVERRIDE.lock()
        && let Some(ref r) = *g
    {
        info.chip_type = r.clone();
        info.description = format!("{r} (Glassbone WDDM)");
    }
    info
}

#[cfg(test)]
mod vm_tests {
    use super::*;

    #[test]
    fn vm_reservation_tracks_reserve_commit_decommit_split() {
        let base = 0x5555_0000_0000usize;
        track_vm_reservation_full(base, 0x4_0000, 0x04, false);
        assert_eq!(
            lookup_vm_reservation(base),
            Some((base, 0x4_0000, 0x04, false, base + 0x4_0000))
        );
        mark_vm_committed(base + 0x1_0000, 0x1_0000);
        assert_eq!(
            lookup_vm_reservation(base),
            Some((base, 0x4_0000, 0x04, false, base + 0x1_0000))
        );
        assert_eq!(
            lookup_vm_reservation(base + 0x1_0000),
            Some((base, 0x4_0000, 0x04, true, base + 0x2_0000))
        );
        assert_eq!(
            lookup_vm_reservation(base + 0x2_0000),
            Some((base, 0x4_0000, 0x04, false, base + 0x4_0000))
        );
        mark_vm_decommitted(base + 0x1_0000, 0x1_0000);
        assert_eq!(
            lookup_vm_reservation(base + 0x1_0000),
            Some((base, 0x4_0000, 0x04, false, base + 0x4_0000))
        );
        untrack_vm_range(base, 0x4_0000);
        assert_eq!(lookup_vm_reservation(base), None);
    }
}
