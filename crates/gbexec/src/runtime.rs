//! Shared runtime primitives for `gbexec`: SUD selector guard, `/dev/glassbone`
//! NT 10.0 syscall bridge, virtual memory handlers, process heap, and UTF-16 helpers.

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
static HEAP_ALLOCS: Mutex<Option<HashMap<usize, Vec<u8>>>> = Mutex::new(None);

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

pub struct SudGuard(u8);

impl SudGuard {
    #[inline]
    pub fn enter() -> Self {
        let prev = SUD_SELECTOR.swap(SUD_ALLOW, Ordering::AcqRel);
        Self(prev)
    }
}

impl Drop for SudGuard {
    #[inline]
    fn drop(&mut self) {
        SUD_SELECTOR.store(self.0, Ordering::Release);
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
