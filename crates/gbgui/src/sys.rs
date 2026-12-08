//! Minimal libc FFI used by the Wayland client, the font/keymap loaders and the
//! process manager. Everything links against the system C library that Rust's
//! `std` already uses on Linux, so the crate keeps zero external dependencies.

use core::ffi::{c_char, c_int, c_void};

pub const POLLIN: i16 = 0x0001;
pub const PROT_READ: c_int = 1;
pub const PROT_WRITE: c_int = 2;
pub const MAP_SHARED: c_int = 0x01;
pub const MAP_PRIVATE: c_int = 0x02;
pub const MFD_CLOEXEC: u32 = 1;
pub const O_CLOEXEC: c_int = 0o2_000_000;
pub const MSG_CMSG_CLOEXEC: c_int = 0x4000_0000;
pub const SOL_SOCKET: c_int = 1;
pub const SCM_RIGHTS: c_int = 1;
pub const SIGTERM: c_int = 15;
pub const SIGKILL: c_int = 9;
pub const RTLD_NOW: c_int = 2;

#[inline]
pub fn map_failed() -> *mut c_void {
    usize::MAX as *mut c_void
}

#[repr(C)]
pub struct PollFd {
    pub fd: c_int,
    pub events: i16,
    pub revents: i16,
}

#[repr(C)]
pub struct IoVec {
    pub iov_base: *mut c_void,
    pub iov_len: usize,
}

#[repr(C)]
pub struct MsgHdr {
    pub msg_name: *mut c_void,
    pub msg_namelen: u32,
    pub msg_iov: *mut IoVec,
    pub msg_iovlen: usize,
    pub msg_control: *mut c_void,
    pub msg_controllen: usize,
    pub msg_flags: c_int,
}

/// `struct cmsghdr` header size on x86_64 (`size_t` + two `int`s).
pub const CMSG_HDR_LEN: usize = 16;

unsafe extern "C" {
    pub fn sendmsg(fd: c_int, msg: *const MsgHdr, flags: c_int) -> isize;
    pub fn recvmsg(fd: c_int, msg: *mut MsgHdr, flags: c_int) -> isize;
    pub fn poll(fds: *mut PollFd, nfds: u64, timeout_ms: c_int) -> c_int;
    pub fn close(fd: c_int) -> c_int;
    pub fn ftruncate(fd: c_int, len: i64) -> c_int;
    pub fn mmap(
        addr: *mut c_void,
        len: usize,
        prot: c_int,
        flags: c_int,
        fd: c_int,
        off: i64,
    ) -> *mut c_void;
    pub fn munmap(addr: *mut c_void, len: usize) -> c_int;
    pub fn memfd_create(name: *const c_char, flags: u32) -> c_int;
    pub fn pipe2(fds: *mut c_int, flags: c_int) -> c_int;
    pub fn kill(pid: c_int, sig: c_int) -> c_int;
    pub fn geteuid() -> u32;
    pub fn ioctl(fd: c_int, request: u64, ...) -> c_int;
    pub fn dlopen(filename: *const c_char, flags: c_int) -> *mut c_void;
    pub fn dlsym(handle: *mut c_void, symbol: *const c_char) -> *mut c_void;
}

/// Resolve a symbol from a `dlopen` handle into a typed function pointer.
///
/// # Safety
/// `T` must be the exact `extern "C" fn` type of the named symbol.
pub unsafe fn sym<T: Copy>(handle: *mut c_void, name: &core::ffi::CStr) -> Option<T> {
    let p = unsafe { dlsym(handle, name.as_ptr()) };
    if p.is_null() {
        None
    } else {
        Some(unsafe { core::mem::transmute_copy(&p) })
    }
}

/// Send `sig` to a process (or a process group when `pid` is negative).
pub fn send_signal(pid: i32, sig: c_int) -> bool {
    unsafe { kill(pid, sig) == 0 }
}

/// `true` if a process with this PID exists and we may signal it.
pub fn pid_alive(pid: i32) -> bool {
    unsafe { kill(pid, 0) == 0 }
}
