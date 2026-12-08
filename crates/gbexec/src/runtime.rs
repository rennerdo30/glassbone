//! Shared runtime primitives for `gbexec`: SUD selector guard, `/dev/glassbone`
//! NT 10.0 syscall bridge, virtual memory handlers, process heap, and UTF-16 helpers.

use core::cell::Cell;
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
static TLS_SLOTS: Mutex<Option<Vec<Option<u64>>>> = Mutex::new(None);

type DynLoadFn = fn(&str) -> Option<u64>;
type DynProcFn = fn(u64, &str) -> Option<u64>;
type ThreadSpawnFn = fn(u64, u64) -> Option<(u64, u32)>;

static DYN_LOAD_FN: Mutex<Option<DynLoadFn>> = Mutex::new(None);
static DYN_PROC_FN: Mutex<Option<DynProcFn>> = Mutex::new(None);
static THREAD_SPAWN_FN: Mutex<Option<ThreadSpawnFn>> = Mutex::new(None);

thread_local! {
    static SUD_ACTIVE_ON_THREAD: Cell<bool> = const { Cell::new(false) };
}

pub fn mark_sud_active_on_current_thread(active: bool) {
    SUD_ACTIVE_ON_THREAD.with(|c| c.set(active));
}

pub fn register_dyn_loader(load_fn: DynLoadFn, proc_fn: DynProcFn) {
    if let Ok(mut g) = DYN_LOAD_FN.lock() {
        *g = Some(load_fn);
    }
    if let Ok(mut g) = DYN_PROC_FN.lock() {
        *g = Some(proc_fn);
    }
}

pub fn register_thread_spawner(spawn_fn: ThreadSpawnFn) {
    if let Ok(mut g) = THREAD_SPAWN_FN.lock() {
        *g = Some(spawn_fn);
    }
}

pub fn spawn_win32_thread(start_addr: u64, param: u64) -> Option<(u64, u32)> {
    let f = (*THREAD_SPAWN_FN.lock().ok()?)?;
    f(start_addr, param)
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
            let prev = SUD_SELECTOR.swap(SUD_ALLOW, Ordering::AcqRel);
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
            SUD_SELECTOR.store(self.0, Ordering::Release);
        }
    }
}

pub fn set_last_error(code: u32) {
    LAST_ERROR.store(code, Ordering::Relaxed);
}

pub fn get_last_error() -> u32 {
    LAST_ERROR.load(Ordering::Relaxed)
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
    let base_ptr = args[1] as *mut u64;
    let size_ptr = args[3] as *mut u64;
    let protect = args[5] as u32;
    if base_ptr.is_null() || size_ptr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let req_size = (unsafe { *size_ptr }) as usize;
    if req_size == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let aligned = (req_size + 4095) & !4095;
    let mut prot = PROT_READ | PROT_WRITE;
    if protect == 0x40 || protect == 0x20 {
        prot |= PROT_EXEC;
    }
    let hint = (unsafe { *base_ptr }) as *mut c_void;
    let mapped = unsafe { mmap(hint, aligned, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0) };
    if mapped == MAP_FAILED {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    unsafe {
        *base_ptr = mapped as u64;
        *size_ptr = aligned as u64;
    }
    STATUS_SUCCESS
}

pub unsafe fn handle_nt_free_vm(args: &[u64; 11]) -> i32 {
    let base_ptr = args[1] as *const u64;
    let size_ptr = args[2] as *const u64;
    if base_ptr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let base = unsafe { *base_ptr };
    if base == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let sz = if !size_ptr.is_null() && unsafe { *size_ptr } != 0 {
        (unsafe { *size_ptr }) as usize
    } else {
        4096
    };
    unsafe { munmap(base as *mut c_void, (sz + 4095) & !4095) };
    STATUS_SUCCESS
}

pub unsafe fn handle_nt_protect_vm(args: &[u64; 11]) -> i32 {
    let base_ptr = args[1] as *const u64;
    let size_ptr = args[2] as *const u64;
    let new_prot = args[3] as u32;
    let old_prot = args[4] as *mut u32;
    if base_ptr.is_null() || size_ptr.is_null() {
        return STATUS_INVALID_PARAMETER;
    }
    let mut prot = PROT_READ;
    if new_prot == 0x04 || new_prot == 0x40 {
        prot |= PROT_WRITE;
    }
    if new_prot == 0x20 || new_prot == 0x40 {
        prot |= PROT_EXEC;
    }
    let base = ((unsafe { *base_ptr }) as usize) & !4095;
    let len = (((unsafe { *size_ptr }) as usize) + 4095) & !4095;
    if unsafe { mprotect(base as *mut c_void, len, prot) } != 0 {
        return STATUS_UNSUCCESSFUL;
    }
    if !old_prot.is_null() {
        unsafe { *old_prot = 0x04 };
    }
    STATUS_SUCCESS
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
        for (i, slot) in slots.iter_mut().enumerate() {
            if slot.is_none() {
                *slot = Some(0);
                return i as u32;
            }
        }
        if slots.len() < 1024 {
            let idx = slots.len() as u32;
            slots.push(Some(0));
            return idx;
        }
    }
    u32::MAX
}

pub fn tls_get(idx: u32) -> u64 {
    TLS_SLOTS
        .lock()
        .ok()
        .and_then(|g| g.as_ref()?.get(idx as usize).copied().flatten())
        .unwrap_or(0)
}

pub fn tls_set(idx: u32, val: u64) -> bool {
    if let Ok(mut guard) = TLS_SLOTS.lock()
        && let Some(slots) = guard.as_mut()
        && let Some(slot) = slots.get_mut(idx as usize)
        && slot.is_some()
    {
        *slot = Some(val);
        return true;
    }
    false
}

pub fn tls_free(idx: u32) -> bool {
    if let Ok(mut guard) = TLS_SLOTS.lock()
        && let Some(slots) = guard.as_mut()
        && let Some(slot) = slots.get_mut(idx as usize)
    {
        *slot = None;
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
