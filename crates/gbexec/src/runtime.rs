//! Shared runtime primitives for `gbexec`: SUD selector guard, `/dev/glassbone`
//! NT 10.0 syscall bridge, virtual memory handlers, process heap, and UTF-16 helpers.

use core::cell::{Cell, RefCell};
use core::ffi::c_void;
use core::sync::atomic::{AtomicI32, AtomicU8, AtomicU32, AtomicU64, Ordering};
use glassbone_uapi::{
    GLASSBONE_IOC_NT_SYSCALL, GbNtSyscall, STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_PARAMETER,
    STATUS_SUCCESS, STATUS_UNSUCCESSFUL,
};
use std::collections::HashMap;
use std::sync::Mutex;

pub const PROT_READ: i32 = 1;
pub const PROT_WRITE: i32 = 2;
pub const PROT_EXEC: i32 = 4;
pub const MAP_PRIVATE: i32 = 0x02;
pub const MAP_FIXED: i32 = 0x10;
pub const MAP_ANONYMOUS: i32 = 0x20;
pub const MAP_FIXED_NOREPLACE: i32 = 0x10_0000;
pub const MAP_FAILED: *mut c_void = !0usize as *mut c_void;

pub const SUD_ALLOW: u8 = 0;
pub const SUD_BLOCK: u8 = 1;

pub static GB_FD: AtomicI32 = AtomicI32::new(-1);
pub static SUD_SELECTOR: AtomicU8 = AtomicU8::new(SUD_ALLOW);
pub static TRACE_SYSCALLS: AtomicU8 = AtomicU8::new(0);
pub static MAIN_IMAGE_BASE: AtomicU64 = AtomicU64::new(0);
pub static LAST_ERROR: AtomicU32 = AtomicU32::new(0);

pub static PROCESS_ARGS: Mutex<Vec<String>> = Mutex::new(Vec::new());
pub static MAIN_EXE_PATH: Mutex<String> = Mutex::new(String::new());
pub static ALLOW_STUBS: AtomicU8 = AtomicU8::new(0);

static HEAP_ALLOCS: Mutex<Option<HashMap<usize, Vec<u8>>>> = Mutex::new(None);
static VM_RESERVATIONS: Mutex<Option<HashMap<usize, usize>>> = Mutex::new(None);
static TLS_SLOTS: Mutex<Option<Vec<bool>>> = Mutex::new(None);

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

pub struct SudGuard(u8, bool);

impl SudGuard {
    #[inline]
    pub fn enter() -> Self {
        let active = SUD_ACTIVE_ON_THREAD.with(|c| c.get());
        if active {
            let prev = sud_swap(SUD_ALLOW);
            Self(prev, true)
        } else {
            Self(SUD_ALLOW, false)
        }
    }
}

impl Drop for SudGuard {
    #[inline]
    fn drop(&mut self) {
        if self.1 {
            sud_set(self.0);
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

pub unsafe fn handle_nt_alloc_vm(args: &[u64; 11]) -> i32 {
    unsafe { handle_nt_alloc_vm_aligned(args, 0x10000) }
}

pub unsafe fn handle_nt_alloc_vm_aligned(args: &[u64; 11], req_align: usize) -> i32 {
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
            "[gbexec-vm] AllocVM(hint={hint_u64:#x}, size={req_size:#x}, type={alloc_type:#x}, prot={protect:#x}, align={req_align:#x})"
        );
    }
    if req_size == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let aligned = (req_size + 4095) & !4095;
    let prot = match protect & 0xFF {
        0x01 => 0, // PAGE_NOACCESS -> PROT_NONE
        0x02 => PROT_READ,
        0x10 => PROT_EXEC,
        0x20 => PROT_READ | PROT_EXEC,
        0x40 | 0x80 => PROT_READ | PROT_WRITE | PROT_EXEC,
        _ => PROT_READ | PROT_WRITE,
    };
    const MEM_COMMIT: u32 = 0x1000;
    const MEM_RESERVE: u32 = 0x2000;
    const MEM_RESET: u32 = 0x0008_0000;
    const MEM_RESET_UNDO: u32 = 0x0100_0000;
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
        unsafe {
            *base_ptr = page_base as u64;
            *size_ptr = len as u64;
        }
        return STATUS_SUCCESS;
    }

    // Exact-address reservation when caller specifies a non-zero BaseAddress + MEM_RESERVE
    // (required by mimalloc / PartitionAlloc / tier0 aligned-segment allocators).
    if hint_u64 != 0 && (alloc_type & MEM_RESERVE) != 0 {
        const STATUS_CONFLICTING_ADDRESSES: i32 = 0xC000_0018u32 as i32;
        let req_base = (hint_u64 as usize) & !0xFFFF;
        let m = unsafe {
            mmap(
                req_base as *mut c_void,
                aligned,
                prot,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE,
                -1,
                0,
            )
        };
        if m == MAP_FAILED || (m as usize) != req_base {
            if m != MAP_FAILED {
                unsafe { munmap(m, aligned) };
            }
            return STATUS_CONFLICTING_ADDRESSES;
        }
        if let Ok(mut g) = VM_RESERVATIONS.lock() {
            g.get_or_insert_with(HashMap::new).insert(req_base, aligned);
        }
        unsafe {
            *base_ptr = req_base as u64;
            *size_ptr = aligned as u64;
        }
        return STATUS_SUCCESS;
    }

    // Windows NT guarantees >= 64KB (AllocationGranularity) alignment for all new reservations,
    // and NtAllocateVirtualMemoryEx can request larger power-of-two alignments (e.g. 128KB/1MB
    // for Windows 11 Segment Heap / Chromium PartitionAlloc).
    let align = if req_align.is_power_of_two() && req_align >= 0x10000 {
        req_align.min(0x0400_0000)
    } else {
        0x10000
    };
    let hint = (hint_u64 as usize & !(align - 1)) as *mut c_void;
    let reserve_len = aligned.saturating_add(align);
    let raw = unsafe { mmap(hint, reserve_len, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) };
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
    if let Ok(mut g) = VM_RESERVATIONS.lock() {
        g.get_or_insert_with(HashMap::new)
            .insert(aligned_addr, aligned);
    }
    unsafe {
        *base_ptr = aligned_addr as u64;
        *size_ptr = aligned as u64;
    }
    STATUS_SUCCESS
}

pub unsafe fn handle_nt_free_vm(args: &[u64; 11]) -> i32 {
    let base_ptr = args[1] as *mut u64;
    let size_ptr = args[2] as *mut u64;
    let free_type = args[3] as u32;
    if base_ptr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let base = unsafe { *base_ptr };
    if base == 0 {
        return STATUS_INVALID_PARAMETER;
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
    const MEM_DECOMMIT: u32 = 0x4000;
    const MEM_RELEASE: u32 = 0x8000;
    const SYS_MADVISE: i64 = 28;
    const MADV_DONTNEED: i64 = 4;
    if (free_type & MEM_DECOMMIT) != 0 && (free_type & MEM_RELEASE) == 0 {
        // Keep virtual range reserved (do NOT unmap) so subsequent MEM_COMMIT succeeds,
        // and discard backing pages with MADV_DONTNEED so recommit yields zero-filled memory
        // just like Windows NT.
        let len = if req_sz == 0 {
            let tracked = VM_RESERVATIONS
                .lock()
                .ok()
                .and_then(|g| g.as_ref().and_then(|m| m.get(&page_base).copied()))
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
    } else {
        // On Windows NT, MEM_RELEASE with RegionSize==0 unmaps the entire tracked reservation,
        // while a non-zero RegionSize (used by ntdll Segment Heap to trim a reservation) unmaps
        // only the requested byte range!
        let len = if req_sz == 0 {
            let tracked = VM_RESERVATIONS
                .lock()
                .ok()
                .and_then(|mut g| g.as_mut().and_then(|m| m.remove(&page_base)))
                .unwrap_or(4096);
            (tracked.max(4096) + 4095) & !4095
        } else {
            let page_end = ((base as usize) + req_sz + 4095) & !4095;
            let req_len = page_end.saturating_sub(page_base).max(4096);
            if let Ok(mut g) = VM_RESERVATIONS.lock()
                && let Some(m) = g.as_mut()
                && let Some(tracked) = m.remove(&page_base)
                && tracked > req_len
            {
                m.insert(page_base + req_len, tracked - req_len);
            }
            req_len
        };
        unsafe {
            munmap(page_base as *mut c_void, len);
            *base_ptr = page_base as u64;
            if !size_ptr.is_null() {
                *size_ptr = len as u64;
            }
        }
    }
    STATUS_SUCCESS
}

pub unsafe fn handle_nt_protect_vm(args: &[u64; 11]) -> i32 {
    let base_ptr = args[1] as *mut u64;
    let size_ptr = args[2] as *mut u64;
    let new_prot = args[3] as u32;
    let old_prot = args[4] as *mut u32;
    if base_ptr.is_null() || size_ptr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let prot = match new_prot & 0xFF {
        0x01 => 0,
        0x02 => PROT_READ,
        0x04 | 0x08 => PROT_READ | PROT_WRITE,
        0x10 => PROT_EXEC,
        0x20 => PROT_READ | PROT_EXEC,
        0x40 | 0x80 => PROT_READ | PROT_WRITE | PROT_EXEC,
        _ => PROT_READ | PROT_WRITE,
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
